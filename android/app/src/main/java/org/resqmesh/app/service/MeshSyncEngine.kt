package org.resqmesh.app.service

import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.resqmesh.app.mesh.BatteryPolicy
import org.resqmesh.app.mesh.DecodedMeshPacket
import org.resqmesh.app.mesh.DutyTier
import org.resqmesh.app.mesh.MeshConstants
import org.resqmesh.app.mesh.Phase2FrameCodec
import org.resqmesh.app.mesh.RateLimiter
import org.resqmesh.app.mesh.RelayIdRotator
import org.resqmesh.app.mesh.RelayPolicy
import org.resqmesh.app.storage.RelayRepository
import org.resqmesh.app.transport.IncomingPayload
import org.resqmesh.app.transport.MeshTransport
import org.resqmesh.app.transport.RelayIdGenerator

data class EngineStats(
    val activeRelayId: String = "",
    val nextRotateAtMs: Long = 0L,
    val dutyTier: DutyTier = DutyTier.NORMAL,
    val batteryPct: Int = 100,
    val isCharging: Boolean = false,
    val running: Boolean = false,
    val pauseAutoRotateForDebug: Boolean = false,
    val droppedMalformed: Int = 0,
    val droppedHopZero: Int = 0,
    val droppedRateLimited: Int = 0,
    val droppedDuplicates: Int = 0,
)

/**
 * Coordinates ID-summary exchange, multi-hop relay storage/forwarding, receipts,
 * rotating relay_ids, battery sampling, and 4-layer rate limiting.
 */
class MeshSyncEngine(
    private val transport: MeshTransport,
    private val repository: RelayRepository,
    private val rateLimiter: RateLimiter,
    private val rotator: RelayIdRotator,
    private val scope: CoroutineScope,
    private val readBattery: () -> Pair<Int, Boolean>,
) {
    private val _stats = MutableStateFlow(EngineStats())
    val stats: StateFlow<EngineStats> = _stats.asStateFlow()

    private var collectorsJob: Job? = null
    private var maintenanceJob: Job? = null
    private var knownPeers: Map<String, String> = emptyMap()

    @Volatile
    private var isRunning: Boolean = false

    fun start() {
        if (isRunning) return
        isRunning = true

        val initialRelayId = RelayIdGenerator.nextRelayId()
        rotator.scheduleNext()
        val (batteryPct, charging) = readBattery()
        _stats.update {
            it.copy(
                activeRelayId = initialRelayId,
                nextRotateAtMs = rotator.nextRotateAtMs,
                dutyTier = BatteryPolicy.tierFor(batteryPct, charging),
                batteryPct = batteryPct,
                isCharging = charging,
                running = true,
            )
        }
        transport.start(MeshTransport.SERVICE_ID_LIVE, initialRelayId)

        scope.launch {
            repository.recordMetric(
                eventType = "BATTERY_SAMPLE",
                detail = "engine_start;charging=$charging;tier=${BatteryPolicy.tierFor(batteryPct, charging).name}",
                elapsedMs = SystemClock.elapsedRealtime(),
            )
        }

        collectorsJob = scope.launch {
            launch {
                transport.connectedPeers.collect { peers ->
                    val newlyConnected = peers.keys - knownPeers.keys
                    knownPeers = peers
                    for (endpointId in newlyConnected) {
                        sendSyncSummary(endpointId)
                    }
                }
            }
            launch {
                transport.incoming.collect { payload ->
                    handleIncoming(payload)
                }
            }
        }

        maintenanceJob = scope.launch {
            var lastBatterySampleMs = System.currentTimeMillis()
            while (isActive && isRunning) {
                delay(15_000L)
                val nowMs = System.currentTimeMillis()
                val (pct, chg) = readBattery()
                val tier = BatteryPolicy.tierFor(pct, chg)
                _stats.update { it.copy(batteryPct = pct, isCharging = chg, dutyTier = tier) }

                if (nowMs - lastBatterySampleMs >= MeshConstants.BATTERY_SAMPLE_INTERVAL_MS) {
                    lastBatterySampleMs = nowMs
                    repository.recordMetric(
                        eventType = "BATTERY_SAMPLE",
                        detail = "periodic;charging=$chg;tier=${tier.name}",
                        elapsedMs = SystemClock.elapsedRealtime(),
                    )
                }

                // Rotate relay_id on schedule (defer while transferring; allow debug pause for room topology tests).
                if (!_stats.value.pauseAutoRotateForDebug &&
                    rotator.shouldRotate(nowMs, transferActive = transport.isTransferActive)
                ) {
                    performRelayIdRotation(nowMs)
                }

                // Re-offer summaries to connected peers periodically so late-arriving frames spread.
                if (knownPeers.isNotEmpty()) {
                    for (endpointId in knownPeers.keys) {
                        sendSyncSummary(endpointId)
                    }
                }
            }
        }
    }

    fun stop() {
        if (!isRunning) return
        isRunning = false
        collectorsJob?.cancel()
        maintenanceJob?.cancel()
        collectorsJob = null
        maintenanceJob = null
        transport.stop()
        knownPeers = emptyMap()
        val (pct, chg) = readBattery()
        scope.launch {
            repository.recordMetric(
                eventType = "BATTERY_SAMPLE",
                detail = "engine_stop;charging=$chg",
                elapsedMs = SystemClock.elapsedRealtime(),
            )
        }
        _stats.update { it.copy(running = false, batteryPct = pct, isCharging = chg) }
    }

    fun setDebugPauseAutoRotate(paused: Boolean) {
        _stats.update { it.copy(pauseAutoRotateForDebug = paused) }
    }

    fun rotateRelayIdNow() {
        if (!isRunning) return
        scope.launch { performRelayIdRotation(System.currentTimeMillis()) }
    }

    suspend fun createAndQueueOwnMessage(
        text: String,
        hopLimit: Int = MeshConstants.MVP_DEFAULT_HOP_LIMIT,
        isControl: Boolean = false,
        customCreatedAtSec: Long? = null,
    ): String {
        val nowSec = customCreatedAtSec ?: (System.currentTimeMillis() / 1000L)
        val frame = Phase2FrameCodec.newTestFrame(
            text = text,
            hopLimit = hopLimit,
            isControl = isControl,
            domainTag = MeshConstants.DOMAIN_LIVE,
            nowSec = nowSec,
            roundTimestamp = customCreatedAtSec == null,
        )
        val res = repository.storeOwnFrame(frame, System.currentTimeMillis(), SystemClock.elapsedRealtime())
        if (isRunning && knownPeers.isNotEmpty()) {
            for (endpointId in knownPeers.keys) {
                sendSyncSummary(endpointId)
            }
        }
        return res.dedupHash
    }

    private suspend fun performRelayIdRotation(nowMs: Long) {
        val newId = RelayIdGenerator.nextRelayId()
        rotator.scheduleNext(nowMs)
        transport.start(MeshTransport.SERVICE_ID_LIVE, newId)
        _stats.update {
            it.copy(
                activeRelayId = newId,
                nextRotateAtMs = rotator.nextRotateAtMs,
            )
        }
        repository.recordMetric(
            eventType = "RELAY_ID_ROTATED",
            peerRelayId = newId,
            detail = "next_ms=${rotator.nextRotateAtMs}",
            nowMs = nowMs,
            elapsedMs = SystemClock.elapsedRealtime(),
        )
    }

    private suspend fun sendSyncSummary(endpointId: String) {
        val hashes = repository.getSummaryHashes(MeshConstants.DOMAIN_LIVE)
        if (hashes.isEmpty()) return
        val bytes = Phase2FrameCodec.encodeSyncSummary(hashes, MeshConstants.DOMAIN_LIVE)
        transport.send(endpointId, bytes)
    }

    private suspend fun handleIncoming(payload: IncomingPayload) {
        val nowMs = payload.receivedAtMs
        val elapsedMs = SystemClock.elapsedRealtime()
        val decoded = Phase2FrameCodec.decode(payload.bytes, MeshConstants.DOMAIN_LIVE)
        if (decoded == null) {
            _stats.update { it.copy(droppedMalformed = it.droppedMalformed + 1) }
            repository.recordMetric(
                eventType = "DROPPED_MALFORMED",
                peerRelayId = payload.fromRelayId,
                detail = "len=${payload.bytes.size}",
                nowMs = nowMs,
                elapsedMs = elapsedMs,
            )
            return
        }

        when (decoded) {
            is DecodedMeshPacket.SyncSummary -> {
                val missing = repository.missingHashes(decoded.hashes)
                    .take(MeshConstants.ENCOUNTER_MAX_FRAMES)
                if (missing.isNotEmpty()) {
                    val req = Phase2FrameCodec.encodeSyncRequest(missing, MeshConstants.DOMAIN_LIVE)
                    transport.send(payload.fromEndpointId, req)
                }
            }

            is DecodedMeshPacket.SyncRequest -> {
                val frames = repository.getForwardable(decoded.hashes)
                for (entity in frames) {
                    val res = transport.send(payload.fromEndpointId, entity.rawBytes)
                    if (res.sent) {
                        repository.recordMetric(
                            eventType = "SENT_TO_PEER",
                            dedupHash = entity.dedupHash,
                            hopLimitRemaining = entity.hopLimit,
                            peerRelayId = payload.fromRelayId,
                            detail = "bytes=${entity.byteSize}",
                            elapsedMs = SystemClock.elapsedRealtime(),
                        )
                    }
                }
            }

            is DecodedMeshPacket.Receipt -> {
                repository.markReceiptReceived(decoded.dedupHashHex, payload.fromRelayId, nowMs, elapsedMs)
            }

            is DecodedMeshPacket.RelayFrame -> {
                val frame = decoded.frame
                val nextHop = RelayPolicy.clampAndDecrementHop(frame.hopLimit)
                if (nextHop == null) {
                    _stats.update { it.copy(droppedHopZero = it.droppedHopZero + 1) }
                    repository.recordMetric(
                        eventType = "DROPPED_HOP0",
                        peerRelayId = payload.fromRelayId,
                        detail = "incomingHop=${frame.hopLimit}",
                        nowMs = nowMs,
                        elapsedMs = elapsedMs,
                    )
                    return
                }

                // O(1) dedup check before consuming rate-limit token budget.
                val hash = Phase2FrameCodec.dedupHashHex(frame)
                if (repository.exists(hash)) {
                    _stats.update { it.copy(droppedDuplicates = it.droppedDuplicates + 1) }
                    repository.recordMetric(
                        eventType = "DROPPED_DUP",
                        dedupHash = hash,
                        hopLimitRemaining = nextHop,
                        peerRelayId = payload.fromRelayId,
                        detail = "pre-rate-limit dedup",
                        nowMs = nowMs,
                        elapsedMs = elapsedMs,
                    )
                    // Still ACK receipt so sender knows we already hold it.
                    transport.send(
                        payload.fromEndpointId,
                        Phase2FrameCodec.encodeReceipt(hash, MeshConstants.DOMAIN_LIVE),
                    )
                    return
                }

                // 4-layer rate limiting (control lane bypasses SOS byte bucket).
                if (!rateLimiter.tryAcceptFrame(payload.fromRelayId, payload.bytes.size, frame.isControlFrame)) {
                    _stats.update { it.copy(droppedRateLimited = it.droppedRateLimited + 1) }
                    repository.recordMetric(
                        eventType = "DROPPED_RATE",
                        dedupHash = hash,
                        peerRelayId = payload.fromRelayId,
                        detail = "bytes=${payload.bytes.size};ctrl=${frame.isControlFrame}",
                        nowMs = nowMs,
                        elapsedMs = elapsedMs,
                    )
                    return
                }

                val res = repository.storeIncomingFrame(
                    frame = frame,
                    rawBytes = decoded.rawBytes,
                    newHopLimit = nextHop,
                    fromRelayId = payload.fromRelayId,
                    nowMs = nowMs,
                    elapsedMs = elapsedMs,
                )

                // Send transport RECEIPT only after Room commit.
                if (res.inserted || res.duplicate) {
                    transport.send(
                        payload.fromEndpointId,
                        Phase2FrameCodec.encodeReceipt(res.dedupHash, MeshConstants.DOMAIN_LIVE),
                    )
                }

                // Opportunistically advertise newly stored forwardable packet to other connected peers.
                if (res.inserted && nextHop > 0) {
                    val others = knownPeers.keys.filter { it != payload.fromEndpointId }
                    for (other in others) {
                        sendSyncSummary(other)
                    }
                }
            }
        }
    }
}
