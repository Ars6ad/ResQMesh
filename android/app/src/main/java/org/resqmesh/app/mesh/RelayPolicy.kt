package org.resqmesh.app.mesh

import kotlin.math.abs

enum class StoragePartition {
    OWN,
    CONTROL,
    RELAY,
}

data class StoredFrameMeta(
    val dedupHash: String,
    val partition: StoragePartition,
    val localReceivedAtMs: Long,
    val byteSize: Int,
    val timesForwarded: Int,
)

/**
 * Pure relay policy rules matching docs/PROTOCOL.md §8:
 * - Never drop an SOS solely because sender's clock is wrong.
 * - Never evict from the busiest time window first.
 * - Own frames are pinned; control frames live in a reserved partition.
 */
object RelayPolicy {

    /**
     * Clamps incoming hop_limit to MAX_HOP_LIMIT and decrements by 1.
     * Returns null if incomingHop <= 0 (must not accept a 0-hop packet on the wire).
     */
    fun clampAndDecrementHop(incomingHop: Int): Int? {
        if (incomingHop <= 0) return null
        return minOf(incomingHop, MeshConstants.MAX_HOP_LIMIT) - 1
    }

    /**
     * Flags wrong sender clocks without ever dropping the frame.
     */
    fun isClockSuspect(createdAtSec: Long, expiresAtSec: Long, localNowMs: Long): Boolean {
        if (expiresAtSec <= createdAtSec) return true
        val createdAtMs = try {
            Math.multiplyExact(createdAtSec, 1000L)
        } catch (_: ArithmeticException) {
            return true
        }
        return abs(localNowMs - createdAtMs) > MeshConstants.CLOCK_SUSPECT_WINDOW_MS
    }

    /**
     * Selects dedupHashes to evict from a single partition (CONTROL or RELAY).
     * Never touches OWN (pinned).
     *
     * Eviction order:
     *   1. Entries older than localNowMs - maxRetentionMs (local receipt time, NOT sender clock).
     *   2. Oldest localReceivedAtMs first (FIFO — never targets the busiest time window).
     *   3. Tie-break within the same 60 s band: highest timesForwarded first, then largest byteSize.
     */
    fun selectEvictionCandidates(
        items: List<StoredFrameMeta>,
        maxCount: Int,
        maxBytes: Long,
        localNowMs: Long,
        maxRetentionMs: Long = MeshConstants.MAX_LOCAL_RETENTION_MS,
    ): List<String> {
        val eligible = items.filter { it.partition != StoragePartition.OWN }
        if (eligible.isEmpty()) return emptyList()

        val expireBefore = localNowMs - maxRetentionMs
        val toEvict = ArrayList<String>()
        val remaining = ArrayList<StoredFrameMeta>(eligible.size)

        for (item in eligible) {
            if (item.localReceivedAtMs < expireBefore) {
                toEvict.add(item.dedupHash)
            } else {
                remaining.add(item)
            }
        }

        var count = remaining.size
        var totalBytes = remaining.sumOf { it.byteSize.toLong() }
        if (count <= maxCount && totalBytes <= maxBytes) return toEvict

        remaining.sortWith(
            compareBy<StoredFrameMeta> { it.localReceivedAtMs / MeshConstants.EVICTION_AGE_BAND_MS }
                .thenByDescending { it.timesForwarded }
                .thenByDescending { it.byteSize }
                .thenBy { it.localReceivedAtMs },
        )

        var idx = 0
        while ((count > maxCount || totalBytes > maxBytes) && idx < remaining.size) {
            val victim = remaining[idx++]
            toEvict.add(victim.dedupHash)
            count--
            totalBytes -= victim.byteSize.toLong()
        }
        return toEvict
    }
}
