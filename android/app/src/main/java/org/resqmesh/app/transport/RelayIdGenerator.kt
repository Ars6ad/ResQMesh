package org.resqmesh.app.transport

import java.security.SecureRandom

/**
 * Generates ephemeral 64-bit random relay IDs (16 lowercase hex chars) for Nearby endpointName.
 * Never derived from hardware identifiers, MAC addresses, phone numbers, or keys.
 */
object RelayIdGenerator {
    private val rng = SecureRandom()
    private const val HEX = "0123456789abcdef"

    fun nextRelayId(byteCount: Int = 8): String {
        val bytes = ByteArray(byteCount)
        rng.nextBytes(bytes)
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX[v ushr 4]
            out[i * 2 + 1] = HEX[v and 0x0F]
        }
        return String(out)
    }

    /**
     * Deterministic tie-breaker to prevent simultaneous mutual requestConnection() collisions
     * when two phones discover each other at the exact same moment.
     * Strictly one peer initiates; exact equality (probability 1/2^64) initiates on neither side.
     */
    fun shouldInitiateConnection(localRelayId: String, remoteRelayId: String): Boolean {
        return localRelayId.compareTo(remoteRelayId) > 0
    }
}
