package org.resqmesh.app.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class Phase1MessageCodecTest {

    @Test
    fun roundTripPreservesAsciiAndIndicUtf8() {
        val texts = listOf(
            "Hello offline phone!",
            "मदद चाहिए / సహాయం / உதவி / ସାହାଯ୍ୟ",
            "",
        )
        for (text in texts) {
            val original = Phase1MessageCodec.newMessage(text, nowMs = 1_766_970_000_123L)
            val encoded = Phase1MessageCodec.encode(original)
            val decoded = Phase1MessageCodec.decode(encoded)
            assertNotNull(decoded)
            assertEquals(original, decoded)
        }
    }

    @Test
    fun rejectsWrongMagic() {
        val encoded = Phase1MessageCodec.encode(Phase1MessageCodec.newMessage("hi", 100L))
        encoded[0] = 0x00
        assertNull(Phase1MessageCodec.decode(encoded))
    }

    @Test
    fun rejectsTruncatedAndLengthMismatch() {
        val encoded = Phase1MessageCodec.encode(Phase1MessageCodec.newMessage("hello", 100L))
        assertNull(Phase1MessageCodec.decode(encoded.copyOfRange(0, 10)))
        assertNull(Phase1MessageCodec.decode(encoded.copyOfRange(0, encoded.size - 1)))
        assertNull(Phase1MessageCodec.decode(encoded + byteArrayOf(0x01)))
    }

    @Test
    fun rejectsOversizedFrame() {
        val oversized = ByteArray(MeshTransport.MAX_FRAME_BYTES + 1)
        oversized[0] = 0x50
        oversized[1] = 0x31
        assertNull(Phase1MessageCodec.decode(oversized))
    }

    @Test
    fun newMessageCapsLengthAtMaxChars() {
        val longText = "a".repeat(Phase1MessageCodec.MAX_TEXT_CHARS + 50)
        val msg = Phase1MessageCodec.newMessage(longText, 1L)
        assertEquals(Phase1MessageCodec.MAX_TEXT_CHARS, msg.text.length)
    }
}
