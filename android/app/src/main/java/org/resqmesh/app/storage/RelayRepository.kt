package org.resqmesh.app.storage

import kotlinx.coroutines.flow.Flow
import org.resqmesh.app.mesh.MeshConstants
import org.resqmesh.app.mesh.Phase2FrameCodec
import org.resqmesh.app.mesh.Phase2TempSha256Hasher
import org.resqmesh.app.mesh.RelayPolicy
import org.resqmesh.app.mesh.StoragePartition
import org.resqmesh.app.mesh.StoredFrameMeta
import org.resqmesh.app.mesh.TestRelayFrame

data class StoreResult(
    val inserted: Boolean,
    val duplicate: Boolean,
    val dedupHash: String,
    val clockSuspect: Boolean,
    val evictedCount: Int,
)

/**
 * Coordinates atomic Room inserts, dedup_hash enforcement, wrong-clock flagging,
 * surge-safe FIFO eviction, and persistent measurement logging.
 */
class RelayRepository(
    private val frameDao: RelayFrameDao,
    private val metricDao: MetricEventDao,
    private val roleProvider: () -> String,
    private val batteryProvider: () -> Int,
) {
    val frames: Flow<List<RelayFrameEntity>> = frameDao.observeAll()
    val recentMetrics: Flow<List<MetricEventEntity>> = metricDao.observeRecent()

    suspend fun exists(dedupHash: String): Boolean = frameDao.exists(dedupHash)

    suspend fun missingHashes(candidateHashes: List<String>): List<String> {
        if (candidateHashes.isEmpty()) return emptyList()
        val existing = frameDao.findExistingHashes(candidateHashes).toHashSet()
        return candidateHashes.filter { it !in existing }
    }

    suspend fun getSummaryHashes(domainTag: Int): List<String> {
        return frameDao.getSummaryHashes(domainTag, MeshConstants.MAX_HASHES_PER_SYNC_FRAME)
    }

    suspend fun getForwardable(hashes: List<String>): List<RelayFrameEntity> {
        if (hashes.isEmpty()) return emptyList()
        return frameDao.getForwardableByHashes(hashes)
    }

    suspend fun storeOwnFrame(
        frame: TestRelayFrame,
        nowMs: Long,
        elapsedMs: Long,
    ): StoreResult {
        val raw = Phase2FrameCodec.encode(frame)
        val hash = Phase2FrameCodec.dedupHashHex(frame)
        val clockSuspect = RelayPolicy.isClockSuspect(frame.createdAtSec, frame.expiresAtSec, nowMs)
        val entity = RelayFrameEntity(
            dedupHash = hash,
            domainTag = frame.domainTag,
            frameType = frame.frameType,
            partition = StoragePartition.OWN.name,
            hopLimit = frame.hopLimit,
            initialHopLimit = frame.hopLimit,
            msgIdHex = Phase2TempSha256Hasher.toHex(frame.msgId),
            textPreview = frame.text,
            createdAtSec = frame.createdAtSec,
            expiresAtSec = frame.expiresAtSec,
            localReceivedAtMs = nowMs,
            localElapsedMs = elapsedMs,
            rawBytes = raw,
            byteSize = raw.size,
            timesForwarded = 0,
            clockSuspect = clockSuspect,
            handedToPeer = false,
            originatedHere = true,
            fromRelayId = "self",
        )
        val rowId = frameDao.insertIgnore(entity)
        val inserted = rowId != -1L
        if (inserted) {
            recordMetric(
                eventType = "CREATED",
                dedupHash = hash,
                hopLimitRemaining = frame.hopLimit,
                peerRelayId = "self",
                detail = if (clockSuspect) "clock_suspect=true;type=${frame.frameType}" else "type=${frame.frameType}",
                nowMs = nowMs,
                elapsedMs = elapsedMs,
            )
        }
        return StoreResult(
            inserted = inserted,
            duplicate = !inserted,
            dedupHash = hash,
            clockSuspect = clockSuspect,
            evictedCount = 0,
        )
    }

    suspend fun storeIncomingFrame(
        frame: TestRelayFrame,
        rawBytes: ByteArray,
        newHopLimit: Int,
        fromRelayId: String,
        nowMs: Long,
        elapsedMs: Long,
    ): StoreResult {
        val hash = Phase2FrameCodec.dedupHashHex(frame)
        // Store updated hop_limit bytes so forwarding sends the decremented value.
        val storedBytes = Phase2FrameCodec.withHopLimit(rawBytes, newHopLimit)
        val clockSuspect = RelayPolicy.isClockSuspect(frame.createdAtSec, frame.expiresAtSec, nowMs)
        val partition = if (frame.isControlFrame) StoragePartition.CONTROL else StoragePartition.RELAY

        val entity = RelayFrameEntity(
            dedupHash = hash,
            domainTag = frame.domainTag,
            frameType = frame.frameType,
            partition = partition.name,
            hopLimit = newHopLimit,
            initialHopLimit = frame.hopLimit,
            msgIdHex = Phase2TempSha256Hasher.toHex(frame.msgId),
            textPreview = frame.text,
            createdAtSec = frame.createdAtSec,
            expiresAtSec = frame.expiresAtSec,
            localReceivedAtMs = nowMs,
            localElapsedMs = elapsedMs,
            rawBytes = storedBytes,
            byteSize = storedBytes.size,
            timesForwarded = 0,
            clockSuspect = clockSuspect,
            handedToPeer = false,
            originatedHere = false,
            fromRelayId = fromRelayId,
        )
        val rowId = frameDao.insertIgnore(entity)
        if (rowId == -1L) {
            recordMetric(
                eventType = "DROPPED_DUP",
                dedupHash = hash,
                hopLimitRemaining = newHopLimit,
                peerRelayId = fromRelayId,
                detail = "dedup_hash match",
                nowMs = nowMs,
                elapsedMs = elapsedMs,
            )
            return StoreResult(false, duplicate = true, dedupHash = hash, clockSuspect = clockSuspect, evictedCount = 0)
        }

        recordMetric(
            eventType = "RECEIVED",
            dedupHash = hash,
            hopLimitRemaining = newHopLimit,
            peerRelayId = fromRelayId,
            detail = "incomingHop=${frame.hopLimit};clock_suspect=$clockSuspect;ctrl=${frame.isControlFrame}",
            nowMs = nowMs,
            elapsedMs = elapsedMs,
        )

        val evicted = enforcePartitionBounds(partition, nowMs, elapsedMs)
        return StoreResult(true, duplicate = false, dedupHash = hash, clockSuspect = clockSuspect, evictedCount = evicted)
    }

    suspend fun markReceiptReceived(
        dedupHash: String,
        peerRelayId: String,
        nowMs: Long,
        elapsedMs: Long,
    ) {
        frameDao.markReceiptReceived(dedupHash)
        recordMetric(
            eventType = "RECEIPT_OK",
            dedupHash = dedupHash,
            hopLimitRemaining = null,
            peerRelayId = peerRelayId,
            detail = "peer committed to Room",
            nowMs = nowMs,
            elapsedMs = elapsedMs,
        )
    }

    suspend fun recordMetric(
        eventType: String,
        dedupHash: String = "",
        hopLimitRemaining: Int? = null,
        peerRelayId: String = "",
        detail: String = "",
        nowMs: Long = System.currentTimeMillis(),
        elapsedMs: Long = 0L,
    ) {
        metricDao.insert(
            MetricEventEntity(
                timestampMs = nowMs,
                elapsedMs = elapsedMs,
                roleLabel = roleProvider(),
                eventType = eventType,
                dedupHash = dedupHash,
                hopLimitRemaining = hopLimitRemaining,
                peerRelayId = peerRelayId,
                batteryPct = batteryProvider(),
                detail = detail,
            ),
        )
    }

    private suspend fun enforcePartitionBounds(
        partition: StoragePartition,
        nowMs: Long,
        elapsedMs: Long,
    ): Int {
        if (partition == StoragePartition.OWN) return 0
        val entries = frameDao.getByPartition(partition.name)
        val meta = entries.map {
            StoredFrameMeta(
                dedupHash = it.dedupHash,
                partition = partition,
                localReceivedAtMs = it.localReceivedAtMs,
                byteSize = it.byteSize,
                timesForwarded = it.timesForwarded,
            )
        }
        val maxCount = if (partition == StoragePartition.CONTROL) {
            MeshConstants.CONTROL_POOL_MAX_MESSAGES
        } else {
            MeshConstants.RELAY_POOL_MAX_MESSAGES
        }
        val maxBytes = if (partition == StoragePartition.CONTROL) {
            MeshConstants.CONTROL_POOL_MAX_BYTES
        } else {
            MeshConstants.RELAY_POOL_MAX_BYTES
        }
        val victims = RelayPolicy.selectEvictionCandidates(meta, maxCount, maxBytes, nowMs)
        if (victims.isEmpty()) return 0

        frameDao.deleteByHashes(victims)
        for (v in victims) {
            recordMetric(
                eventType = "EVICTED",
                dedupHash = v,
                peerRelayId = "",
                detail = "partition=${partition.name}",
                nowMs = nowMs,
                elapsedMs = elapsedMs,
            )
        }
        return victims.size
    }

    suspend fun exportMetricsCsv(): String {
        val rows = metricDao.getAllAsc()
        val sb = StringBuilder()
        sb.appendLine("id,timestamp_ms,elapsed_ms,role,event_type,dedup_hash,hop_remaining,peer_relay_id,battery_pct,detail")
        for (r in rows) {
            val safeDetail = r.detail.replace("\"", "\"\"").replace("\n", " ")
            sb.appendLine(
                "${r.id},${r.timestampMs},${r.elapsedMs},\"${r.roleLabel}\",${r.eventType},${r.dedupHash},${r.hopLimitRemaining ?: ""},${r.peerRelayId},${r.batteryPct},\"$safeDetail\"",
            )
        }
        return sb.toString()
    }

    suspend fun exportMetricsJson(): String {
        val rows = metricDao.getAllAsc()
        val sb = StringBuilder()
        sb.append("[\n")
        rows.forEachIndexed { idx, r ->
            val safeDetail = r.detail
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", " ")
            val hopJson = r.hopLimitRemaining?.toString() ?: "null"
            sb.append(
                """  {"id":${r.id},"timestamp_ms":${r.timestampMs},"elapsed_ms":${r.elapsedMs},"role":"${r.roleLabel}","event_type":"${r.eventType}","dedup_hash":"${r.dedupHash}","hop_remaining":$hopJson,"peer_relay_id":"${r.peerRelayId}","battery_pct":${r.batteryPct},"detail":"$safeDetail"}""",
            )
            if (idx != rows.lastIndex) sb.append(",")
            sb.append("\n")
        }
        sb.append("]\n")
        return sb.toString()
    }

    suspend fun clearAllForTest() {
        frameDao.clearAll()
        metricDao.clearAll()
    }
}
