package org.resqmesh.app.mesh

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RateLimiterTest {

    @Test
    fun enforcesEncounterCapAndCooldown() {
        var now = 0L
        val limiter = RateLimiter(
            clockMs = { now },
            encounterMaxFrames = 2,
            encounterMaxBytes = 1000,
            peerCooldownMs = 30_000L,
        )
        assertTrue(limiter.tryAcceptConnection("peer1"))
        assertTrue(limiter.tryAcceptFrame("peer1", 100, isControlFrame = false))
        assertTrue(limiter.tryAcceptFrame("peer1", 100, isControlFrame = false))
        assertFalse(limiter.tryAcceptFrame("peer1", 100, isControlFrame = false))

        limiter.onEncounterClosed("peer1")
        assertTrue(limiter.isPeerOnCooldown("peer1"))
        assertFalse(limiter.tryAcceptConnection("peer1"))

        now += 30_000L
        assertFalse(limiter.isPeerOnCooldown("peer1"))
        assertTrue(limiter.tryAcceptConnection("peer1"))
    }

    @Test
    fun rotatingRelayIdsCannotBypassGlobalByteCapAndControlLaneStillPasses() {
        val now = 0L
        val limiter = RateLimiter(
            clockMs = { now },
            maxGlobalBytesPerMin = 1000L,
            globalBurstBytes = 1000L,
            encounterMaxFrames = 10,
            encounterMaxBytes = 1000,
            maxConnectionsPerMin = 100,
        )
        var accepted = 0
        repeat(10) { i ->
            val sybilId = "sybil_%04d".format(i)
            if (limiter.tryAcceptFrame(sybilId, 250, isControlFrame = false)) {
                accepted++
            }
        }
        assertEquals(4, accepted) // 4 * 250 = 1000 B global cap

        // Layer 3: control frames still pass even when SOS global bucket is exhausted!
        assertTrue(limiter.tryAcceptFrame("sybil_9999", 500, isControlFrame = true))
    }

    private fun assertEquals(expected: Int, actual: Int) {
        org.junit.Assert.assertEquals(expected, actual)
    }
}
