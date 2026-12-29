package org.resqmesh.app.transport

import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import org.resqmesh.app.mesh.MeshConstants

/**
 * Transport abstraction so Google Nearby Connections can be replaced or simulated
 * in unit tests, Phase 2 multi-hop debugging, and Phase 8 simulations.
 */
interface MeshTransport {
    val state: StateFlow<TransportState>
    val connectedPeers: StateFlow<Map<String, String>> // endpointId -> relayId
    val discoveredPeers: StateFlow<Map<String, String>> // recently seen relayId -> endpointId
    val incoming: SharedFlow<IncomingPayload>
    val isTransferActive: Boolean

    fun start(serviceId: String, relayId: String)
    fun stop()
    suspend fun send(endpointId: String, bytes: ByteArray): SendResult

    companion object {
        const val SERVICE_ID_LIVE = "org.resqmesh.live.v1"
        const val SERVICE_ID_PRACTICE = "org.resqmesh.practice.v1"
        const val MAX_FRAME_BYTES = MeshConstants.MAX_FRAME_BYTES
        const val MAX_CONCURRENT_CONNECTIONS = 3
    }
}

sealed interface TransportState {
    data object Stopped : TransportState
    data class Running(val relayId: String, val peerCount: Int) : TransportState
    data class Error(val message: String) : TransportState
}

data class IncomingPayload(
    val fromEndpointId: String,
    val fromRelayId: String,
    val bytes: ByteArray,
    val receivedAtMs: Long,
)

data class SendResult(
    val sent: Boolean,
    val reason: String? = null,
)
