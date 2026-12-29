package org.resqmesh.app.mesh

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom

/**
 * TEMPORARY Phase 2 unencrypted relay packet (NOT encrypted, NOT signed).
 * Replaced in Phase 3 by SOSFrame and ControlFrame per docs/PROTOCOL.md.
 *
 * Fixed binary header (big-endian), zero CBOR/JSON parsing on relays:
 *   [0]        version (1 B)
 *   [1]        domain_tag (1 B: 0x01 LIVE, 0x02 PRACTICE)
 *   [2]        frame_type (1 B: 0x01 TEST_SOS, 0x02 TEST_CTRL)
 *   [3]        hop_limit (1 B, MUTABLE — excluded from dedup hash)
 *   [4..19]    msg_id (16 B random)
 *   [20..27]   created_at_sec (8 B int64, untrusted sender claim)
 *   [28..35]   expires_at_sec (8 B int64, derived from created_at_sec)
 *   [36..37]   payload_len (2 B uint16)
 *   [38..38+N] payload (N B UTF-8 test text)
 *   [38+N..]   pow_nonce (8 B uint64 placeholder — excluded from dedup hash)
 */
data class TestRelayFrame(
    val version: Int,
    val domainTag: Int,
    val frameType: Int,
    val hopLimit: Int,
    val msgId: ByteArray,
    val createdAtSec: Long,
    val expiresAtSec: Long,
    val payload: ByteArray,
    val powNonce: Long,
) {
    val isControlFrame: Boolean get() = frameType == MeshConstants.FRAME_TEST_CTRL
    val text: String get() = String(payload, Charsets.UTF_8)
}

sealed interface DecodedMeshPacket {
    data class RelayFrame(val frame: TestRelayFrame, val rawBytes: ByteArray) : DecodedMeshPacket
    data class SyncSummary(val hashes: List<String>) : DecodedMeshPacket
    data class SyncRequest(val hashes: List<String>) : DecodedMeshPacket
    data class Receipt(val dedupHashHex: String) : DecodedMeshPacket
}

object Phase2FrameCodec {
    const val HEADER_BYTES = 38
    const val TRAILER_POW_BYTES = 8
    const val FIXED_OVERHEAD = HEADER_BYTES + TRAILER_POW_BYTES // 46 B
    const val MAX_TEXT_CHARS = 500
    const val ROUND_BUCKET_SEC = 300L
    const val DEFAULT_TTL_SEC = 72L * 3600L

    private val DEDUP_PREFIX = "ResQMesh-P2-Dedup-v1".toByteArray(Charsets.US_ASCII)
    private val rng = SecureRandom()

    fun newTestFrame(
        text: String,
        hopLimit: Int = MeshConstants.MVP_DEFAULT_HOP_LIMIT,
        isControl: Boolean = false,
        domainTag: Int = MeshConstants.DOMAIN_LIVE,
        nowSec: Long = System.currentTimeMillis() / 1000L,
        roundTimestamp: Boolean = true,
        ttlSec: Long = DEFAULT_TTL_SEC,
    ): TestRelayFrame {
        val msgId = ByteArray(16)
        rng.nextBytes(msgId)
        val createdAt = if (roundTimestamp) (nowSec / ROUND_BUCKET_SEC) * ROUND_BUCKET_SEC else nowSec
        val expiresAt = createdAt + ttlSec
        val payload = text.take(MAX_TEXT_CHARS).toByteArray(Charsets.UTF_8)
        return TestRelayFrame(
            version = MeshConstants.PROTOCOL_VERSION,
            domainTag = domainTag,
            frameType = if (isControl) MeshConstants.FRAME_TEST_CTRL else MeshConstants.FRAME_TEST_SOS,
            hopLimit = hopLimit.coerceIn(0, MeshConstants.MAX_HOP_LIMIT),
            msgId = msgId,
            createdAtSec = createdAt,
            expiresAtSec = expiresAt,
            payload = payload,
            powNonce = 0L,
        )
    }

    fun encode(frame: TestRelayFrame): ByteArray {
        require(frame.msgId.size == 16) { "msgId must be 16 bytes" }
        val total = FIXED_OVERHEAD + frame.payload.size
        require(total <= MeshConstants.MAX_FRAME_BYTES) {
            "Frame ($total B) exceeds ${MeshConstants.MAX_FRAME_BYTES} B"
        }
        val buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN)
        buf.put(frame.version.toByte())
        buf.put(frame.domainTag.toByte())
        buf.put(frame.frameType.toByte())
        buf.put(frame.hopLimit.coerceIn(0, 255).toByte())
        buf.put(frame.msgId)
        buf.putLong(frame.createdAtSec)
        buf.putLong(frame.expiresAtSec)
        buf.putShort(frame.payload.size.toShort())
        buf.put(frame.payload)
        buf.putLong(frame.powNonce)
        return buf.array()
    }

    fun withHopLimit(rawBytes: ByteArray, newHopLimit: Int): ByteArray {
        val copy = rawBytes.copyOf()
        copy[3] = newHopLimit.coerceIn(0, 255).toByte()
        return copy
    }

    /**
     * Deduplication hash over unchanging fields ONLY — explicitly EXCLUDES hop_limit & pow_nonce.
     */
    fun dedupHashHex(
        frame: TestRelayFrame,
        hasher: DedupHasher = Phase2TempSha256Hasher,
    ): String {
        val inputSize = DEDUP_PREFIX.size + 1 + 1 + 1 + 16 + 8 + 8 + 2 + frame.payload.size
        val buf = ByteBuffer.allocate(inputSize).order(ByteOrder.BIG_ENDIAN)
        buf.put(DEDUP_PREFIX)
        buf.put(frame.version.toByte())
        buf.put(frame.domainTag.toByte())
        buf.put(frame.frameType.toByte())
        buf.put(frame.msgId)
        buf.putLong(frame.createdAtSec)
        buf.putLong(frame.expiresAtSec)
        buf.putShort(frame.payload.size.toShort())
        buf.put(frame.payload)
        return hasher.hashHex(buf.array())
    }

    fun encodeSyncSummary(
        hashes: List<String>,
        domainTag: Int = MeshConstants.DOMAIN_LIVE,
    ): ByteArray = encodeHashList(MeshConstants.FRAME_SYNC_SUMMARY, hashes, domainTag)

    fun encodeSyncRequest(
        hashes: List<String>,
        domainTag: Int = MeshConstants.DOMAIN_LIVE,
    ): ByteArray = encodeHashList(MeshConstants.FRAME_SYNC_REQUEST, hashes, domainTag)

    fun encodeReceipt(
        dedupHashHex: String,
        domainTag: Int = MeshConstants.DOMAIN_LIVE,
    ): ByteArray {
        val hashBytes = Phase2TempSha256Hasher.fromHex(dedupHashHex)
        require(hashBytes.size == 32) { "dedup hash must be 32 bytes" }
        val buf = ByteBuffer.allocate(3 + 32).order(ByteOrder.BIG_ENDIAN)
        buf.put(MeshConstants.PROTOCOL_VERSION.toByte())
        buf.put(domainTag.toByte())
        buf.put(MeshConstants.FRAME_RECEIPT.toByte())
        buf.put(hashBytes)
        return buf.array()
    }

    private fun encodeHashList(frameType: Int, hashes: List<String>, domainTag: Int): ByteArray {
        val capped = hashes.take(MeshConstants.MAX_HASHES_PER_SYNC_FRAME)
        val total = 5 + capped.size * 32
        val buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN)
        buf.put(MeshConstants.PROTOCOL_VERSION.toByte())
        buf.put(domainTag.toByte())
        buf.put(frameType.toByte())
        buf.putShort(capped.size.toShort())
        for (h in capped) {
            val bytes = Phase2TempSha256Hasher.fromHex(h)
            require(bytes.size == 32) { "dedup hash must be 32 bytes" }
            buf.put(bytes)
        }
        return buf.array()
    }

    fun decode(
        bytes: ByteArray,
        expectedDomainTag: Int = MeshConstants.DOMAIN_LIVE,
    ): DecodedMeshPacket? {
        if (bytes.size < 3 || bytes.size > MeshConstants.MAX_FRAME_BYTES) return null
        val version = bytes[0].toInt() and 0xFF
        val domain = bytes[1].toInt() and 0xFF
        val type = bytes[2].toInt() and 0xFF
        if (version != MeshConstants.PROTOCOL_VERSION || domain != expectedDomainTag) return null

        return when (type) {
            MeshConstants.FRAME_TEST_SOS, MeshConstants.FRAME_TEST_CTRL -> decodeRelayFrame(bytes, version, domain, type)
            MeshConstants.FRAME_SYNC_SUMMARY -> decodeHashList(bytes)?.let { DecodedMeshPacket.SyncSummary(it) }
            MeshConstants.FRAME_SYNC_REQUEST -> decodeHashList(bytes)?.let { DecodedMeshPacket.SyncRequest(it) }
            MeshConstants.FRAME_RECEIPT -> {
                if (bytes.size != 35) return null
                DecodedMeshPacket.Receipt(Phase2TempSha256Hasher.toHex(bytes.copyOfRange(3, 35)))
            }
            else -> null
        }
    }

    private fun decodeRelayFrame(
        bytes: ByteArray,
        version: Int,
        domain: Int,
        type: Int,
    ): DecodedMeshPacket.RelayFrame? {
        if (bytes.size < FIXED_OVERHEAD) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        buf.position(3)
        val hopLimit = buf.get().toInt() and 0xFF
        val msgId = ByteArray(16)
        buf.get(msgId)
        val createdAtSec = buf.long
        val expiresAtSec = buf.long
        val payloadLen = buf.short.toInt() and 0xFFFF
        if (FIXED_OVERHEAD + payloadLen != bytes.size) return null
        val payload = ByteArray(payloadLen)
        buf.get(payload)
        val powNonce = buf.long
        val frame = TestRelayFrame(
            version = version,
            domainTag = domain,
            frameType = type,
            hopLimit = hopLimit,
            msgId = msgId,
            createdAtSec = createdAtSec,
            expiresAtSec = expiresAtSec,
            payload = payload,
            powNonce = powNonce,
        )
        return DecodedMeshPacket.RelayFrame(frame, bytes.copyOf())
    }

    private fun decodeHashList(bytes: ByteArray): List<String>? {
        if (bytes.size < 5) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        buf.position(3)
        val count = buf.short.toInt() and 0xFFFF
        if (count > MeshConstants.MAX_HASHES_PER_SYNC_FRAME) return null
        if (5 + count * 32 != bytes.size) return null
        val out = ArrayList<String>(count)
        val tmp = ByteArray(32)
        repeat(count) {
            buf.get(tmp)
            out.add(Phase2TempSha256Hasher.toHex(tmp))
        }
        return out
    }
}
