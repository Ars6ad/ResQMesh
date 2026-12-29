package org.resqmesh.app.mesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayPolicyTest {

    @Test
    fun hopClampAndDecrementEnforcesBounds() {
        assertNull(RelayPolicy.clampAndDecrementHop(0))
        assertNull(RelayPolicy.clampAndDecrementHop(-5))
        assertEquals(0, RelayPolicy.clampAndDecrementHop(1))
        assertEquals(2, RelayPolicy.clampAndDecrementHop(3))
        assertEquals(MeshConstants.MAX_HOP_LIMIT - 1, RelayPolicy.clampAndDecrementHop(99))
    }

    @Test
    fun wrongClockIsFlaggedNotRejected() {
        val nowMs = 1_766_970_000_000L // 2025/2026 range
        val okSec = nowMs / 1000L
        assertFalse(RelayPolicy.isClockSuspect(okSec, okSec + 3600L, nowMs))
        assertTrue(RelayPolicy.isClockSuspect(86_400L, 86_400L + 3600L, nowMs)) // 1970
        assertTrue(RelayPolicy.isClockSuspect(4_070_908_800L, 4_070_912_400L, nowMs)) // 2099
        assertTrue(RelayPolicy.isClockSuspect(okSec, okSec - 10L, nowMs)) // expires <= created
    }

    @Test
    fun evictionNeverTargetsBusiestWindowAndPinsOwn() {
        val now = 10_000_000L
        // 1 old item (10 min ago), 5 genuine surge items in the latest minute, 1 own pinned item.
        val items = mutableListOf(
            StoredFrameMeta("own1", StoragePartition.OWN, now - 900_000L, 100, 0),
            StoredFrameMeta("old1", StoragePartition.RELAY, now - 600_000L, 100, 0),
        )
        repeat(5) { idx ->
            items.add(StoredFrameMeta("surge$idx", StoragePartition.RELAY, now - 10_000L + idx, 100, 0))
        }

        val victims = RelayPolicy.selectEvictionCandidates(
            items = items,
            maxCount = 5,
            maxBytes = 10_000L,
            localNowMs = now,
        )
        // Only old1 should be evicted; own1 is pinned and all 5 surge items survive!
        assertEquals(listOf("old1"), victims)
    }

    @Test
    fun evictionDropsExpiredByLocalReceiptFirstAndTieBreaksByForwardedThenSize() {
        val now = 100_000_000L
        val items = listOf(
            StoredFrameMeta("expired", StoragePartition.RELAY, now - MeshConstants.MAX_LOCAL_RETENTION_MS - 1_000L, 50, 0),
            StoredFrameMeta("bandA_fwd0_small", StoragePartition.RELAY, now - 120_000L, 50, 0),
            StoredFrameMeta("bandA_fwd5_small", StoragePartition.RELAY, now - 115_000L, 50, 5),
            StoredFrameMeta("bandA_fwd5_big", StoragePartition.RELAY, now - 110_000L, 500, 5),
            StoredFrameMeta("recent", StoragePartition.RELAY, now - 1_000L, 50, 0),
        )
        val victims = RelayPolicy.selectEvictionCandidates(
            items = items,
            maxCount = 2,
            maxBytes = 10_000L,
            localNowMs = now,
        )
        // expired first, then within bandA: highest timesForwarded + largest size first.
        assertEquals(listOf("expired", "bandA_fwd5_big", "bandA_fwd5_small"), victims)
    }
}
