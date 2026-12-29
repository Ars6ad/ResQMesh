package org.resqmesh.app.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CanonicalCborTest {

    @Test
    fun encodesCanonicalPrimitivesAndSortedIntMaps() {
        // Map with keys inserted out of order MUST encode sorted: 1, 2, 24
        val unsorted = linkedMapOf<Int, Any?>(
            24 to true,
            2 to "hi",
            1 to 42L,
        )
        val encoded = CanonicalCbor.encode(unsorted)
        val decoded = CanonicalCbor.decodeStrict(encoded) as Map<*, *>
        assertEquals(listOf(1, 2, 24), decoded.keys.toList())
        assertEquals(42L, decoded[1])
        assertEquals("hi", decoded[2])
        assertEquals(true, decoded[24])
    }

    @Test
    fun roundTripsIndicUtf8NegativeIntAndBytes() {
        val raw = byteArrayOf(0x00, 0x01, 0x7F, 0xFF.toByte())
        val map = linkedMapOf<Int, Any?>(
            1 to -123456L,
            2 to raw,
            3 to "मदद / సహాయం / உதவி / ସାହାଯ୍ୟ",
            4 to false,
            5 to null,
        )
        val decoded = CanonicalCbor.decodeStrict(CanonicalCbor.encode(map)) as Map<*, *>
        assertEquals(-123456L, decoded[1])
        assertArrayEquals(raw, decoded[2] as ByteArray)
        assertEquals("मदद / సహాయం / உதவி / ସାହାଯ୍ୟ", decoded[3])
        assertFalse(decoded[4] as Boolean)
        assertEquals(null, decoded[5])
    }

    @Test
    fun rejectsNonCanonicalUnsortedDuplicateTrailingIndefiniteAndFloats() {
        // Non-canonical uint8 (1 encoded in 2 bytes)
        assertThrows(CanonicalCbor.CborException::class.java) {
            CanonicalCbor.decodeStrict(byteArrayOf(0x18, 0x01))
        }
        // Unsorted map keys: {2: 1, 1: 1}
        assertThrows(CanonicalCbor.CborException::class.java) {
            CanonicalCbor.decodeStrict(byteArrayOf(0xA2.toByte(), 0x02, 0x01, 0x01, 0x01))
        }
        // Duplicate map keys: {1: 1, 1: 2}
        assertThrows(CanonicalCbor.CborException::class.java) {
            CanonicalCbor.decodeStrict(byteArrayOf(0xA2.toByte(), 0x01, 0x01, 0x01, 0x02))
        }
        // Trailing byte
        assertThrows(CanonicalCbor.CborException::class.java) {
            CanonicalCbor.decodeStrict(byteArrayOf(0x01, 0x00))
        }
        // Indefinite array
        assertThrows(CanonicalCbor.CborException::class.java) {
            CanonicalCbor.decodeStrict(byteArrayOf(0x9F.toByte(), 0x01, 0xFF.toByte()))
        }
        // Float16 rejected (0xF9 0x00 0x00)
        assertThrows(CanonicalCbor.CborException::class.java) {
            CanonicalCbor.decodeStrict(byteArrayOf(0xF9.toByte(), 0x00, 0x00))
        }
        // Tag rejected (0xC0)
        assertThrows(CanonicalCbor.CborException::class.java) {
            CanonicalCbor.decodeStrict(byteArrayOf(0xC0.toByte(), 0x60))
        }
        assertTrue(true)
    }
}
