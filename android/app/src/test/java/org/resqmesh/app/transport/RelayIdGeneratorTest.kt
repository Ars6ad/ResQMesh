package org.resqmesh.app.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayIdGeneratorTest {

    @Test
    fun nextRelayIdIs16LowercaseHexChars() {
        val id = RelayIdGenerator.nextRelayId()
        assertEquals(16, id.length)
        assertTrue(id.matches(Regex("^[0-9a-f]{16}$")))
    }

    @Test
    fun consecutiveRelayIdsDiffer() {
        val a = RelayIdGenerator.nextRelayId()
        val b = RelayIdGenerator.nextRelayId()
        assertNotEquals(a, b)
    }

    @Test
    fun tieBreakerIsStrictlyAsymmetric() {
        val low = "0000000000000001"
        val high = "fffffffffffffffe"
        assertTrue(RelayIdGenerator.shouldInitiateConnection(high, low))
        assertFalse(RelayIdGenerator.shouldInitiateConnection(low, high))
        assertFalse(RelayIdGenerator.shouldInitiateConnection(low, low))
    }
}
