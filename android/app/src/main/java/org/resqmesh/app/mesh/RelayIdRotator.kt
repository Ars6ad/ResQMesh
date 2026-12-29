package org.resqmesh.app.mesh

import java.security.SecureRandom

/**
 * Tracks ephemeral relay_id rotation: every 15 min ± 3 min random jitter.
 * Never swaps mid-transfer; defers until active transfer ends.
 */
class RelayIdRotator(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val jitterFraction: () -> Double = { rng.nextDouble() * 2.0 - 1.0 },
    private val baseMs: Long = MeshConstants.RELAY_ID_ROTATE_BASE_MS,
    private val jitterMs: Long = MeshConstants.RELAY_ID_ROTATE_JITTER_MS,
) {
    var nextRotateAtMs: Long = computeNextDeadline(clockMs())
        private set

    fun scheduleNext(nowMs: Long = clockMs()): Long {
        nextRotateAtMs = computeNextDeadline(nowMs)
        return nextRotateAtMs
    }

    fun shouldRotate(nowMs: Long = clockMs(), transferActive: Boolean = false): Boolean {
        if (transferActive) return false
        return nowMs >= nextRotateAtMs
    }

    fun msUntilRotation(nowMs: Long = clockMs()): Long = (nextRotateAtMs - nowMs).coerceAtLeast(0L)

    private fun computeNextDeadline(nowMs: Long): Long {
        val offset = (jitterFraction().coerceIn(-1.0, 1.0) * jitterMs).toLong()
        return nowMs + baseMs + offset
    }

    companion object {
        private val rng = SecureRandom()
    }
}
