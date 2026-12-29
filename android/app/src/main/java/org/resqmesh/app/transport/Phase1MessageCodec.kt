package org.resqmesh.app.transport

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom

/**
 * TEMPORARY Phase 1 plaintext test packet ONLY (NOT encrypted, NOT signed).
 * Replaced in Phase 3 by SOSFrame and ControlFrame per docs/PROTOCOL.md.
 *
 * Layout (big-endian):
 *   [0..1]  magic = 0x50, 0x31 ("P1")
 *   [2..9]  id (8 random bytes)
 *   [10..17] sentAtMs (int64)
 *   [18..19] textLen (uint16)
 *   [20..]  UTF-8 text bytes
 */
data class Phase1TestMessage(
    val idHex: String,
    val sentAtMs: Long,
    val text: String,
)

object Phase1MessageCodec {
    private const val MAGIC_0: Byte = 0x50
    private const val MAGIC_1: Byte = 0x31
    private const val HEADER_BYTES = 20
    const val MAX_TEXT_CHARS = 500
    private const val HEX = "0123456789abcdef"
    private val rng = SecureRandom()

    fun newMessage(text: String, nowMs: Long = System.currentTimeMillis()): Phase1TestMessage {
        val trimmed = text.take(MAX_TEXT_CHARS)
        val id = ByteArray(8)
        rng.nextBytes(id)
        return Phase1TestMessage(
            idHex = toHex(id),
            sentAtMs = nowMs,
            text = trimmed,
        )
    }

    fun encode(msg: Phase1TestMessage): ByteArray {
        val idBytes = fromHex8(msg.idHex)
        val textBytes = msg.text.toByteArray(Charsets.UTF_8)
        val total = HEADER_BYTES + textBytes.size
        require(total <= MeshTransport.MAX_FRAME_BYTES) {
            "Encoded message ($total B) exceeds ${MeshTransport.MAX_FRAME_BYTES} B limit"
        }
        val buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN)
        buf.put(MAGIC_0)
        buf.put(MAGIC_1)
        buf.put(idBytes)
        buf.putLong(msg.sentAtMs)
        buf.putShort(textBytes.size.toShort())
        buf.put(textBytes)
        return buf.array()
    }

    fun decode(bytes: ByteArray): Phase1TestMessage? {
        if (bytes.size < HEADER_BYTES || bytes.size > MeshTransport.MAX_FRAME_BYTES) return null
        if (bytes[0] != MAGIC_0 || bytes[1] != MAGIC_1) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        buf.position(2)
        val idBytes = ByteArray(8)
        buf.get(idBytes)
        val sentAtMs = buf.long
        val textLen = buf.short.toInt() and 0xFFFF
        if (HEADER_BYTES + textLen != bytes.size) return null
        val textBytes = ByteArray(textLen)
        buf.get(textBytes)
        return Phase1TestMessage(
            idHex = toHex(idBytes),
            sentAtMs = sentAtMs,
            text = String(textBytes, Charsets.UTF_8),
        )
    }

    private fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX[v ushr 4]
            out[i * 2 + 1] = HEX[v and 0x0F]
        }
        return String(out)
    }

    private fun fromHex8(hex: String): ByteArray {
        require(hex.length == 16) { "Expected 16 hex chars for message id" }
        val out = ByteArray(8)
        for (i in out.indices) {
            val hi = hex[i * 2].digitToInt(16)
            val lo = hex[i * 2 + 1].digitToInt(16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
