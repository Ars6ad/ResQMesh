package org.resqmesh.app.transport

import android.content.Context
import android.util.Log
import com.google.android.gms.nearby.Nearby
import com.google.android.gms.nearby.connection.AdvertisingOptions
import com.google.android.gms.nearby.connection.ConnectionInfo
import com.google.android.gms.nearby.connection.ConnectionLifecycleCallback
import com.google.android.gms.nearby.connection.ConnectionResolution
import com.google.android.gms.nearby.connection.ConnectionsClient
import com.google.android.gms.nearby.connection.ConnectionsStatusCodes
import com.google.android.gms.nearby.connection.DiscoveredEndpointInfo
import com.google.android.gms.nearby.connection.DiscoveryOptions
import com.google.android.gms.nearby.connection.EndpointDiscoveryCallback
import com.google.android.gms.nearby.connection.Payload
import com.google.android.gms.nearby.connection.PayloadCallback
import com.google.android.gms.nearby.connection.PayloadTransferUpdate
import com.google.android.gms.nearby.connection.Strategy
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.suspendCancellableCoroutine
import org.resqmesh.app.BuildConfig
import org.resqmesh.app.mesh.RateLimiter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume

/**
 * Google Nearby Connections implementation using Strategy.P2P_CLUSTER.
 * Phase 2 integrates:
 * - bidirectional debug-only PeerBlocklist (strict no-op in release builds),
 * - Layer 1/2 connection cooldown & global accepts/min via RateLimiter,
 * - discovered peer tracking for one-tap debug blocking,
 * - active transfer counter so relay_id rotation never cuts off an in-flight send.
 */
class NearbyClusterTransport(
    context: Context,
    private val peerBlocklist: PeerBlocklist,
    private val rateLimiter: RateLimiter,
) : MeshTransport {

    private val client: ConnectionsClient = Nearby.getConnectionsClient(context.applicationContext)

    private val _state = MutableStateFlow<TransportState>(TransportState.Stopped)
    override val state: StateFlow<TransportState> = _state.asStateFlow()

    private val _connectedPeers = MutableStateFlow<Map<String, String>>(emptyMap())
    override val connectedPeers: StateFlow<Map<String, String>> = _connectedPeers.asStateFlow()

    private val _discoveredPeers = MutableStateFlow<Map<String, String>>(emptyMap())
    override val discoveredPeers: StateFlow<Map<String, String>> = _discoveredPeers.asStateFlow()

    private val _incoming = MutableSharedFlow<IncomingPayload>(extraBufferCapacity = 64)
    override val incoming: SharedFlow<IncomingPayload> = _incoming.asSharedFlow()

    private val pendingRelayIds = ConcurrentHashMap<String, String>()
    private val inFlightConnections = ConcurrentHashMap.newKeySet<String>()
    private val activeSends = AtomicInteger(0)

    override val isTransferActive: Boolean
        get() = activeSends.get() > 0 || inFlightConnections.isNotEmpty()

    @Volatile
    private var activeRelayId: String = ""

    @Volatile
    private var started: Boolean = false

    private val strategy = Strategy.P2P_CLUSTER

    private val payloadCallback = object : PayloadCallback() {
        override fun onPayloadReceived(endpointId: String, payload: Payload) {
            if (payload.type != Payload.Type.BYTES) return
            val bytes = payload.asBytes() ?: return
            if (bytes.size > MeshTransport.MAX_FRAME_BYTES) {
                logDebug("Dropping oversized payload (${bytes.size} B) from $endpointId")
                return
            }
            val remoteRelayId = _connectedPeers.value[endpointId] ?: "unknown"
            _incoming.tryEmit(
                IncomingPayload(
                    fromEndpointId = endpointId,
                    fromRelayId = remoteRelayId,
                    bytes = bytes,
                    receivedAtMs = System.currentTimeMillis(),
                ),
            )
        }

        override fun onPayloadTransferUpdate(endpointId: String, update: PayloadTransferUpdate) {
            // Byte payloads arrive atomically in onPayloadReceived.
        }
    }

    private val connectionLifecycleCallback = object : ConnectionLifecycleCallback() {
        override fun onConnectionInitiated(endpointId: String, info: ConnectionInfo) {
            val remoteRelayId = info.endpointName
            recordDiscoveredPeer(remoteRelayId, endpointId)

            if (peerBlocklist.isBlocked(remoteRelayId)) {
                logDebug("Rejecting blocked peer $remoteRelayId (debug blocklist)")
                rejectAndCleanup(endpointId)
                return
            }

            // Enforce incoming connection cooldown + global accepts/min for non-self-initiated links.
            val wasInitiatedHere = inFlightConnections.contains(endpointId)
            if (!wasInitiatedHere && !rateLimiter.tryAcceptConnection(remoteRelayId)) {
                logDebug("Rejecting $remoteRelayId (cooldown or global conn/min limit)")
                rejectAndCleanup(endpointId)
                return
            }

            pendingRelayIds[endpointId] = remoteRelayId
            val activeCount = _connectedPeers.value.size + pendingRelayIds.size
            if (activeCount > MeshTransport.MAX_CONCURRENT_CONNECTIONS) {
                logDebug("Rejecting $endpointId: connection cap reached")
                rejectAndCleanup(endpointId)
                return
            }
            client.acceptConnection(endpointId, payloadCallback)
                .addOnFailureListener { e ->
                    logDebug("acceptConnection failed for $endpointId: ${e.message}")
                    pendingRelayIds.remove(endpointId)
                    inFlightConnections.remove(endpointId)
                }
        }

        override fun onConnectionResult(endpointId: String, result: ConnectionResolution) {
            inFlightConnections.remove(endpointId)
            val remoteRelayId = pendingRelayIds.remove(endpointId) ?: "unknown"
            when (result.status.statusCode) {
                ConnectionsStatusCodes.STATUS_OK -> {
                    rateLimiter.onEncounterStarted(remoteRelayId)
                    _connectedPeers.update { it + (endpointId to remoteRelayId) }
                    updateRunningState()
                    logDebug("Connected to peer $endpointId (relay=$remoteRelayId)")
                }

                else -> {
                    logDebug("Connection failed ($endpointId): status=${result.status.statusCode}")
                }
            }
        }

        override fun onDisconnected(endpointId: String) {
            pendingRelayIds.remove(endpointId)
            inFlightConnections.remove(endpointId)
            var disconnectedRelayId: String? = null
            _connectedPeers.update { current ->
                disconnectedRelayId = current[endpointId]
                if (disconnectedRelayId != null) current - endpointId else current
            }
            disconnectedRelayId?.let { relayId ->
                rateLimiter.onEncounterClosed(relayId)
                updateRunningState()
                logDebug("Disconnected from peer $endpointId (relay=$relayId)")
            }
        }
    }

    private val endpointDiscoveryCallback = object : EndpointDiscoveryCallback() {
        override fun onEndpointFound(endpointId: String, info: DiscoveredEndpointInfo) {
            if (!started) return
            val remoteRelayId = info.endpointName
            recordDiscoveredPeer(remoteRelayId, endpointId)

            if (peerBlocklist.isBlocked(remoteRelayId)) {
                logDebug("Skipping blocked peer $remoteRelayId (debug blocklist)")
                return
            }
            if (_connectedPeers.value.containsKey(endpointId)) return
            if (_connectedPeers.value.size >= MeshTransport.MAX_CONCURRENT_CONNECTIONS) return
            if (rateLimiter.isPeerOnCooldown(remoteRelayId)) {
                logDebug("Skipping $remoteRelayId (cooldown active)")
                return
            }
            if (!RelayIdGenerator.shouldInitiateConnection(activeRelayId, remoteRelayId)) {
                logDebug("Deferring initiation to $remoteRelayId (tie-breaker)")
                return
            }
            if (!inFlightConnections.add(endpointId)) return

            pendingRelayIds[endpointId] = remoteRelayId
            client.requestConnection(activeRelayId, endpointId, connectionLifecycleCallback)
                .addOnFailureListener { e ->
                    logDebug("requestConnection failed for $endpointId: ${e.message}")
                    pendingRelayIds.remove(endpointId)
                    inFlightConnections.remove(endpointId)
                }
        }

        override fun onEndpointLost(endpointId: String) {
            logDebug("Endpoint lost: $endpointId")
        }
    }

    override fun start(serviceId: String, relayId: String) {
        if (started) stop()
        activeRelayId = relayId
        started = true
        _connectedPeers.value = emptyMap()
        pendingRelayIds.clear()
        inFlightConnections.clear()

        val advOptions = AdvertisingOptions.Builder().setStrategy(strategy).build()
        val discOptions = DiscoveryOptions.Builder().setStrategy(strategy).build()

        var advReady = false
        var discReady = false

        fun checkReady() {
            if (advReady && discReady && started) {
                updateRunningState()
            }
        }

        client.startAdvertising(activeRelayId, serviceId, connectionLifecycleCallback, advOptions)
            .addOnSuccessListener {
                advReady = true
                checkReady()
            }
            .addOnFailureListener { e ->
                handleStartFailure("Advertising failed: ${e.message}")
            }

        client.startDiscovery(serviceId, endpointDiscoveryCallback, discOptions)
            .addOnSuccessListener {
                discReady = true
                checkReady()
            }
            .addOnFailureListener { e ->
                handleStartFailure("Discovery failed: ${e.message}")
            }
    }

    override fun stop() {
        started = false
        client.stopAdvertising()
        client.stopDiscovery()
        client.stopAllEndpoints()
        pendingRelayIds.clear()
        inFlightConnections.clear()
        _connectedPeers.value = emptyMap()
        _state.value = TransportState.Stopped
    }

    override suspend fun send(endpointId: String, bytes: ByteArray): SendResult {
        if (!started) return SendResult(false, "Transport is stopped")
        if (bytes.size > MeshTransport.MAX_FRAME_BYTES) {
            return SendResult(false, "Payload exceeds ${MeshTransport.MAX_FRAME_BYTES} B limit")
        }
        if (!_connectedPeers.value.containsKey(endpointId)) {
            return SendResult(false, "Peer is not connected")
        }

        activeSends.incrementAndGet()
        try {
            return suspendCancellableCoroutine { cont ->
                client.sendPayload(endpointId, Payload.fromBytes(bytes))
                    .addOnSuccessListener {
                        if (cont.isActive) cont.resume(SendResult(true))
                    }
                    .addOnFailureListener { e ->
                        if (cont.isActive) cont.resume(SendResult(false, e.message ?: "Send failed"))
                    }
            }
        } finally {
            activeSends.decrementAndGet()
        }
    }

    private fun rejectAndCleanup(endpointId: String) {
        pendingRelayIds.remove(endpointId)
        inFlightConnections.remove(endpointId)
        client.rejectConnection(endpointId)
    }

    private fun recordDiscoveredPeer(relayId: String, endpointId: String) {
        _discoveredPeers.update { current ->
            val trimmed = if (current.size >= 32 && !current.containsKey(relayId)) {
                current.entries.drop(1).associate { it.key to it.value }
            } else {
                current
            }
            trimmed + (relayId to endpointId)
        }
    }

    private fun handleStartFailure(message: String) {
        if (!started) return
        stop()
        _state.value = TransportState.Error(message)
    }

    private fun updateRunningState() {
        _state.value = TransportState.Running(
            relayId = activeRelayId,
            peerCount = _connectedPeers.value.size,
        )
    }

    private fun logDebug(msg: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, msg)
        }
    }

    companion object {
        private const val TAG = "NearbyCluster"
    }
}
