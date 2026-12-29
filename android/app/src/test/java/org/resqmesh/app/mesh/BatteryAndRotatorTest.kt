package org.resqmesh.app.mesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BatteryAndRotatorTest {

    @Test
    fun batteryPolicySelectsExpectedDutyTiers() {
        assertEquals(DutyTier.NORMAL, BatteryPolicy.tierFor(80, isCharging = false))
        assertEquals(DutyTier.NORMAL, BatteryPolicy.tierFor(10, isCharging = true))
        assertEquals(DutyTier.SAVING, BatteryPolicy.tierFor(25, isCharging = false))
        assertEquals(DutyTier.LOW_POWER, BatteryPolicy.tierFor(12, isCharging = false))
    }

    @Test
    fun rotatorRespectsJitterAndDefersDuringTransfer() {
        var now = 1_000_000L
        val rotator = RelayIdRotator(
            clockMs = { now },
            jitterFraction = { 0.5 }, // +1.5 min on 15 min base = 16.5 min
        )
        assertEquals(1_000_000L + 16L * 60_000L + 30_000L, rotator.nextRotateAtMs)
        assertFalse(rotator.shouldRotate(now, transferActive = false))

        now = rotator.nextRotateAtMs + 1000L
        assertFalse(rotator.shouldRotate(now, transferActive = true))
        assertTrue(rotator.shouldRotate(now, transferActive = false))
    }
}
