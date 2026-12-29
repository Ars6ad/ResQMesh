package org.resqmesh.app.mesh

/**
 * 4-layer Sybil-resistant rate limiter (docs/PROTOCOL.md §9.2).
 * Rotating relay_id cannot bypass global ingress caps or starve the reserved control lane.
 */
class RateLimiter(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val maxConnectionsPerMin: Int = MeshConstants.GLOBAL_MAX_CONNECTIONS_PER_MIN,
    private val maxGlobalBytesPerMin: Long = MeshConstants.GLOBAL_MAX_INGRESS_BYTES_PER_MIN,
    private val globalBurstBytes: Long = MeshConstants.GLOBAL_INGRESS_BURST_BYTES,
    private val encounterMaxFrames: Int = MeshConstants.ENCOUNTER_MAX_FRAMES,
    private val encounterMaxBytes: Int = MeshConstants.ENCOUNTER_MAX_BYTES,
    private val peerCooldownMs: Long = MeshConstants.PEER_COOLDOWN_MS,
) {
    private data class EncounterBudget(var frames: Int = 0, var bytes: Int = 0)

    private val lock = Any()
    private val recentConnectionsMs = ArrayDeque<Long>()
    private val peerLastDisconnectMs = LinkedHashMap<String, Long>(64, 0.75f, true)
    private val activeEncounters = HashMap<String, EncounterBudget>()

    private var tokenBytes: Double = globalBurstBytes.toDouble()
    private var lastRefillMs: Long = clockMs()

    fun isPeerOnCooldown(relayId: String): Boolean = synchronized(lock) {
        val last = peerLastDisconnectMs[relayId] ?: return false
        val elapsed = clockMs() - last
        if (elapsed >= peerCooldownMs) {
            peerLastDisconnectMs.remove(relayId)
            return false
        }
        return true
    }

    /**
     * Checks global incoming connection rate + per-relay_id cooldown.
     */
    fun tryAcceptConnection(relayId: String): Boolean = synchronized(lock) {
        val now = clockMs()
        if (isPeerOnCooldownLocked(relayId, now)) return false
        pruneWindow(now)
        if (recentConnectionsMs.size >= maxConnectionsPerMin) return false
        recentConnectionsMs.addLast(now)
        activeEncounters[relayId] = EncounterBudget()
        return true
    }

    fun onEncounterStarted(relayId: String) = synchronized(lock) {
        activeEncounters[relayId] = EncounterBudget()
    }

    fun onEncounterClosed(relayId: String) = synchronized(lock) {
        activeEncounters.remove(relayId)
        peerLastDisconnectMs[relayId] = clockMs()
        // Cap cooldown map so Sybil churn of random relay_ids cannot grow memory unboundedly.
        while (peerLastDisconnectMs.size > MAX_TRACKED_COOLDOWNS) {
            val oldestKey = peerLastDisconnectMs.entries.iterator().next().key
            peerLastDisconnectMs.remove(oldestKey)
        }
    }

    /**
     * Evaluates whether an incoming relay frame is allowed.
     * Control frames bypass the unauthenticated SOS byte bucket (Layer 3 priority lane).
     */
    fun tryAcceptFrame(relayId: String, byteSize: Int, isControlFrame: Boolean): Boolean = synchronized(lock) {
        if (isControlFrame) return true
        val now = clockMs()
        refillTokensLocked(now)

        val encounter = activeEncounters.getOrPut(relayId) { EncounterBudget() }
        if (encounter.frames >= encounterMaxFrames) return false
        if (encounter.bytes + byteSize > encounterMaxBytes) return false
        if (tokenBytes < byteSize.toDouble()) return false

        encounter.frames++
        encounter.bytes += byteSize
        tokenBytes -= byteSize.toDouble()
        return true
    }

    fun availableGlobalBytes(): Long = synchronized(lock) {
        refillTokensLocked(clockMs())
        tokenBytes.toLong()
    }

    private fun isPeerOnCooldownLocked(relayId: String, now: Long): Boolean {
        val last = peerLastDisconnectMs[relayId] ?: return false
        if (now - last >= peerCooldownMs) {
            peerLastDisconnectMs.remove(relayId)
            return false
        }
        return true
    }

    private fun pruneWindow(now: Long) {
        val cutoff = now - 60_000L
        while (recentConnectionsMs.isNotEmpty() && recentConnectionsMs.first() < cutoff) {
            recentConnectionsMs.removeFirst()
        }
    }

    private fun refillTokensLocked(now: Long) {
        val elapsedMs = (now - lastRefillMs).coerceAtLeast(0L)
        lastRefillMs = now
        val refill = (elapsedMs / 60_000.0) * maxGlobalBytesPerMin.toDouble()
        tokenBytes = minOf(globalBurstBytes.toDouble(), tokenBytes + refill)
    }

    companion object {
        private const val MAX_TRACKED_COOLDOWNS = 256
    }
}
