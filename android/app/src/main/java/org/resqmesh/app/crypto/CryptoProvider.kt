package org.resqmesh.app.crypto

/**
 * Abstraction over libsodium primitives (Lazysodium Android in app, Lazysodium Java in JVM tests).
 * Allows replacing Lazysodium with direct JNI over libsodium without touching protocol code.
 */
interface CryptoProvider {
    fun blake2b256(input: ByteArray): ByteArray
    fun cryptoBoxSeal(message: ByteArray, recipientPubKey32: ByteArray): ByteArray
    fun cryptoBoxSealOpen(sealed: ByteArray, recipientPubKey32: ByteArray, recipientPrivKey32: ByteArray): ByteArray?
    fun ed25519KeyPairFromSeed(seed32: ByteArray): Pair<ByteArray, ByteArray> // (pub32, priv64)
    fun ed25519SignDetached(message: ByteArray, privKey64: ByteArray): ByteArray // sig64
    fun ed25519VerifyDetached(sig64: ByteArray, message: ByteArray, pubKey32: ByteArray): Boolean
    fun randomBytes(count: Int): ByteArray
}

object CryptoUtil {
    private const val HEX = "0123456789abcdef"
    private val KEY_ID_PREFIX = "ResQMesh-KeyID-v1".toByteArray(Charsets.US_ASCII)

    fun deriveKeyId(crypto: CryptoProvider, pubKey32: ByteArray): ByteArray {
        require(pubKey32.size == 32) { "Public key must be 32 bytes" }
        val input = ByteArray(KEY_ID_PREFIX.size + 32)
        System.arraycopy(KEY_ID_PREFIX, 0, input, 0, KEY_ID_PREFIX.size)
        System.arraycopy(pubKey32, 0, input, KEY_ID_PREFIX.size, 32)
        return crypto.blake2b256(input).copyOfRange(0, 8)
    }

    fun leadingZeroBits(digest: ByteArray): Int {
        var total = 0
        for (b in digest) {
            val v = b.toInt() and 0xFF
            if (v == 0) {
                total += 8
            } else {
                total += Integer.numberOfLeadingZeros(v) - 24
                break
            }
        }
        return total
    }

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
