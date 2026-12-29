package org.resqmesh.app.mesh

import java.security.MessageDigest

/**
 * Abstracts the 256-bit deduplication hash so Phase 3 can swap in libsodium BLAKE2b-256
 * without changing relay, Room, or sync code.
 */
interface DedupHasher {
    fun hashHex(bytes: ByteArray): String
    fun hashBytes(bytes: ByteArray): ByteArray
}

/**
 * TEMPORARY Phase 2 hasher using JVM SHA-256 (avoids pulling Lazysodium before Phase 3).
 * Replaced by libsodium BLAKE2b-256 in Phase 3 per docs/PROTOCOL.md §4.2.
 */
object Phase2TempSha256Hasher : DedupHasher {
    private const val HEX = "0123456789abcdef"

    override fun hashBytes(bytes: ByteArray): ByteArray {
        return MessageDigest.getInstance("SHA-256").digest(bytes)
    }

    override fun hashHex(bytes: ByteArray): String = toHex(hashBytes(bytes))

    fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX[v ushr 4]
            out[i * 2 + 1] = HEX[v and 0x0F]
        }
        return String(out)
    }

    fun fromHex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Hex length must be even" }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hex[i * 2].digitToInt(16)
            val lo = hex[i * 2 + 1].digitToInt(16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
