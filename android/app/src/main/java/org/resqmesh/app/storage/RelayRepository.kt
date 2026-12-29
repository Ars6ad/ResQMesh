package org.resqmesh.app.storage

import kotlinx.coroutines.flow.Flow
import org.resqmesh.app.mesh.MeshConstants
import org.resqmesh.app.mesh.RelayPolicy
import org.resqmesh.app.mesh.StoragePartition
import org.resqmesh.app.mesh.StoredFrameMeta
import org.resqmesh.app.protocol.DecodedAck
import org.resqmesh.app.protocol.DecodedAlert
import org.resqmesh.app.protocol.ResQMeshFrames

data class StoreResult(
    val inserted: Boolean,
    val duplicate: Boolean,
    val dedupHash: String,
    val clockSuspect: Boolean,
    val evictedCount: Int,
)

/**
 * Coordinates atomic Room storage for domain-isolated (LIVE vs PRACTICE) SOSFrames,
 * ControlFrames, OwnSosStatus ladder, VerifiedAlert inbox, eviction, and metrics export.
 */
class RelayRepository(
    private val frameDao: RelayFrameDao,
    private val metricDao: MetricEventDao,
    private val alertDao: VerifiedAlertDao,
    private val ownSosDao: OwnSosStatusDao,
    private val roleProvider: () -> String,
    private val batteryProvider: () -> Int,
) {
    fun observeFrames(domainTag: Int): Flow<List<RelayFrameEntity>> = frameDao.observeByDomain(domainTag)
    fun observeAlerts(domainTag: Int): Flow<List<VerifiedAlertEntity>> = alertDao.observeByDomain(domainTag)
    fun observeOwnSos(domainTag: Int): Flow<List<OwnSosStatusEntity>> = ownSosDao.observeByDomain(domainTag)

    suspend fun exists(dedupHash: String): Boolean = frameDao.exists(dedupHash)

    suspend fun missingHashes(domainTag: Int, candidateHashes: List<String>): List<String> {
        if (candidateHashes.isEmpty()) return emptyList()
        val existing = frameDao.findExistingHashes(domainTag, candidateHashes).toHashSet()
        return candidateHashes.filter { it !in existing }
    }

    suspend fun getSummaryHashes(domainTag: Int): List<String> {
        return frameDao.getSummaryHashes(domainTag, MeshConstants.MAX_HASHES_PER_SYNC_FRAME)
    }

    suspend fun getForwardable(domainTag: Int, hashes: List<String>): List<RelayFrameEntity> {
        if (hashes.isEmpty()) return emptyList()
        return frameDao.getForwardableByHashes(domainTag, hashes)
    }

    /** Hard-coded LIVE-only selector so PRACTICE SOS frames can never leave the phone. */
    suspend fun getLiveSosForGateway(limit: Int = 200): List<RelayFrameEntity> =
        frameDao.getByDomainAndType(ResQMeshFrames.DOMAIN_LIVE, ResQMeshFrames.FRAME_SOS, limit)

    suspend fun storeOwnSos(
        domainTag: Int,
        built: ResQMeshFrames.BuiltSos,
        hopLimit: Int,
        sosTypeCode: Int,
        injuryCode: Int,
        headcount: Int,
        textNote: String,
        locationSummary: String,
        nowMs: Long,
        elapsedMs: Long,
    ): StoreResult {
        val clockSuspect = RelayPolicy.isClockSuspect(built.createdAtSec, built.expiresAtSec, nowMs)
        val frameEntity = RelayFrameEntity(
            dedupHash = built.dedupHashHex,
            domainTag = domainTag,
            frameType = ResQMeshFrames.FRAME_SOS,
            partition = StoragePartition.OWN.name,
            hopLimit = hopLimit,
            initialHopLimit = hopLimit,
            msgIdHex = built.msgIdHex,
            textPreview = "Encrypted SOS (sealed to district key)",
            createdAtSec = built.createdAtSec,
            expiresAtSec = built.expiresAtSec,
            localReceivedAtMs = nowMs,
            localElapsedMs = elapsedMs,
            rawBytes = built.frameBytes,
            byteSize = built.frameBytes.size,
            timesForwarded = 0,
            clockSuspect = clockSuspect,
            handedToPeer = false,
            originatedHere = true,
            fromRelayId = "self",
        )
        val rowId = frameDao.insertIgnore(frameEntity)
        val inserted = rowId != -1L
        if (inserted) {
            ownSosDao.upsert(
                OwnSosStatusEntity(
                    dedupHash = built.dedupHashHex,
                    domainTag = domainTag,
                    ackTokenHex = built.ackTokenHex,
                    sosTypeCode = sosTypeCode,
                    injuryCode = injuryCode,
                    headcount = headcount,
                    textNote = textNote,
                    locationSummary = locationSummary,
                    statusStep = 1, // Saved
                    createdAtSec = built.createdAtSec,
                    expiresAtSec = built.expiresAtSec,
                    clockSuspect = clockSuspect,
                    powElapsedMs = built.powElapsedMs,
                    ackNote = "",
                ),
            )
            recordMetric(
                eventType = "CREATED_SOS",
                dedupHash = built.dedupHashHex,
                hopLimitRemaining = hopLimit,
                peerRelayId = "self",
                detail = "domain=$domainTag;pow_ms=${built.powElapsedMs};bytes=${built.frameBytes.size};clock_suspect=$clockSuspect",
                nowMs = nowMs,
                elapsedMs = elapsedMs,
            )
        }
        return StoreResult(inserted, !inserted, built.dedupHashHex, clockSuspect, 0)
    }

    suspend fun storeIncomingRelayFrame(
        domainTag: Int,
        frameType: Int,
        dedupHashHex: String,
        msgIdHex: String,
        incomingHop: Int,
        newHopLimit: Int,
        createdAtSec: Long,
        expiresAtSec: Long,
        rawBytes: ByteArray,
        textPreview: String,
        fromRelayId: String,
        nowMs: Long,
        elapsedMs: Long,
    ): StoreResult {
        val storedBytes = ResQMeshFrames.withHopLimit(rawBytes, newHopLimit)
        val clockSuspect = RelayPolicy.isClockSuspect(createdAtSec, expiresAtSec, nowMs)
        val isControl = frameType != ResQMeshFrames.FRAME_SOS
        val partition = if (isControl) StoragePartition.CONTROL else StoragePartition.RELAY

        val entity = RelayFrameEntity(
            dedupHash = dedupHashHex,
            domainTag = domainTag,
            frameType = frameType,
            partition = partition.name,
            hopLimit = newHopLimit,
            initialHopLimit = incomingHop,
            msgIdHex = msgIdHex,
            textPreview = textPreview,
            createdAtSec = createdAtSec,
            expiresAtSec = expiresAtSec,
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
                dedupHash = dedupHashHex,
                hopLimitRemaining = newHopLimit,
                peerRelayId = fromRelayId,
                detail = "dedup_hash match",
                nowMs = nowMs,
                elapsedMs = elapsedMs,
            )
            return StoreResult(false, true, dedupHashHex, clockSuspect, 0)
        }
        recordMetric(
            eventType = "RECEIVED",
            dedupHash = dedupHashHex,
            hopLimitRemaining = newHopLimit,
            peerRelayId = fromRelayId,
            detail = "domain=$domainTag;type=$frameType;incomingHop=$incomingHop;clock_suspect=$clockSuspect",
            nowMs = nowMs,
            elapsedMs = elapsedMs,
        )
        val evicted = enforcePartitionBounds(domainTag, partition, nowMs, elapsedMs)
        return StoreResult(true, false, dedupHashHex, clockSuspect, evicted)
    }

    suspend fun saveVerifiedAlert(domainTag: Int, dedupHashHex: String, alert: DecodedAlert, nowMs: Long) {
        alertDao.insertIgnore(
            VerifiedAlertEntity(
                dedupHash = dedupHashHex,
                domainTag = domainTag,
                alertSeq = alert.alertSeq,
                severityCode = alert.severity.code,
                title = alert.title,
                body = alert.body,
                districtCode = alert.districtCode,
                lang = alert.lang,
                createdAtSec = alert.createdAtSec,
                expiresAtSec = alert.expiresAtSec,
                signerKeyIdHex = alert.signerKeyIdHex,
                verifiedAtMs = nowMs,
            ),
        )
    }

    suspend fun applySignedAck(domainTag: Int, ack: DecodedAck): Int {
        return ownSosDao.applySignedAck(
            domainTag = domainTag,
            ackTokenHex = ack.ackTokenHex,
            newStep = ack.status.code,
            note = ack.note ?: ack.status.label,
        )
    }

    suspend fun latestAckToken(domainTag: Int): String? = ownSosDao.latestAckToken(domainTag)

    suspend fun markReceiptReceived(
        dedupHash: String,
        peerRelayId: String,
        nowMs: Long,
        elapsedMs: Long,
    ) {
        frameDao.markReceiptReceived(dedupHash)
        ownSosDao.markHandedToPeer(dedupHash)
        recordMetric(
            eventType = "RECEIPT_OK",
            dedupHash = dedupHash,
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
        domainTag: Int,
        partition: StoragePartition,
        nowMs: Long,
        elapsedMs: Long,
    ): Int {
        if (partition == StoragePartition.OWN) return 0
        val entries = frameDao.getByPartition(domainTag, partition.name)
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
            recordMetric("EVICTED", dedupHash = v, detail = "partition=${partition.name}", nowMs = nowMs, elapsedMs = elapsedMs)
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
            val safeDetail = r.detail.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ")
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
        alertDao.clearAll()
        ownSosDao.clearAll()
        metricDao.clearAll()
    }
}
