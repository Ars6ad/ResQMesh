package org.resqmesh.app.protocol

import org.resqmesh.app.crypto.CryptoProvider
import org.resqmesh.app.crypto.CryptoUtil
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * ResQMesh v1 binary outer framing matching docs/PROTOCOL.md byte-for-byte.
 *
 * - SOSFrame (0x01): 54 B fixed overhead, anonymous uplink (no sender signature / stable ID),
 *   PoW over complete sealed packet (excl. mutable hop_limit), sos_dedup_hash excl. hop_limit & pow_nonce.
 * - ControlFrame (0x02 ALERT, 0x03 ACK, 0x04 KEYSET): 78 B fixed overhead, key_id in header,
 *   no PoW, Ed25519 signature verified BEFORE CBOR parse.
 */
object ResQMeshFrames {
    const val PROTOCOL_VERSION: Int = 0x01
    const val DOMAIN_LIVE: Int = 0x01
    const val DOMAIN_PRACTICE: Int = 0x02

    const val FRAME_SOS: Int = 0x01
    const val FRAME_ALERT: Int = 0x02
    const val FRAME_ACK: Int = 0x03
    const val FRAME_KEYSET: Int = 0x04

    // Transport-only control frames for duty-cycled ID-summary sync (same domain_tag!).
    const val FRAME_SYNC_SUMMARY: Int = 0x10
    const val FRAME_SYNC_REQUEST: Int = 0x11
    const val FRAME_RECEIPT: Int = 0x12

    const val MAX_FRAME_BYTES: Int = 4096
    const val MAX_HOP_LIMIT: Int = 10
    const val SOS_OVERHEAD: Int = 54
    const val CTRL_OVERHEAD: Int = 78
    const val SEALED_BOX_OVERHEAD: Int = 48
    const val ROUND_BUCKET_SEC: Long = 300L
    const val DEFAULT_TTL_SEC: Long = 72L * 3600L
    const val MAX_TTL_SEC: Long = 7L * 24L * 3600L
    const val DEFAULT_MIN_POW_BITS: Int = 14
    const val MAX_HASHES_PER_SYNC_FRAME: Int = 120

    private val PREFIX_POW = "ResQMesh-PoW-v1".toByteArray(Charsets.US_ASCII)
    private val PREFIX_SOS_DEDUP = "ResQMesh-SOS-Dedup-v1".toByteArray(Charsets.US_ASCII)
    private val PREFIX_SOS_INNER = "ResQMesh-SOS-Inner-v1".toByteArray(Charsets.US_ASCII)
    private val PREFIX_CTRL_SIG = "ResQMesh-Ctrl-v1".toByteArray(Charsets.US_ASCII)
    private val PREFIX_CTRL_DEDUP = "ResQMesh-Ctrl-Dedup-v1".toByteArray(Charsets.US_ASCII)

    fun roundCreatedAt(nowEpochSec: Long): Long {
        return Math.floorDiv(nowEpochSec, ROUND_BUCKET_SEC) * ROUND_BUCKET_SEC
    }

    fun withHopLimit(rawBytes: ByteArray, newHopLimit: Int): ByteArray {
        val copy = rawBytes.copyOf()
        copy[3] = newHopLimit.coerceIn(0, 255).toByte()
        return copy
    }

    data class BuiltSos(
        val frameBytes: ByteArray,
        val dedupHashHex: String,
        val msgIdHex: String,
        val ackTokenHex: String,
        val createdAtSec: Long,
        val expiresAtSec: Long,
        val powNonce: Long,
        val powElapsedMs: Long,
    )

    data class ParsedSosHeader(
        val version: Int,
        val domainTag: Int,
        val frameType: Int,
        val hopLimit: Int,
        val keyId: ByteArray,
        val msgId: ByteArray,
        val createdAtSec: Long,
        val expiresAtSec: Long,
        val sealedPayload: ByteArray,
        val powNonce: Long,
        val powHash: ByteArray,
        val dedupHashHex: String,
    )

    data class ParsedControl(
        val version: Int,
        val domainTag: Int,
        val frameType: Int,
        val hopLimit: Int,
        val keyId: ByteArray,
        val signedBody: ByteArray,
        val sig: ByteArray,
        val dedupHashHex: String,
        val decodedMap: Map<Int, Any?>,
    )

    fun buildSosFrame(
        crypto: CryptoProvider,
        domainTag: Int,
        hopLimit: Int,
        districtX25519Pub: ByteArray,
        devicePub32: ByteArray,
        devicePriv64: ByteArray,
        sosType: SosType,
        injury: InjuryLevel,
        headcount: Int,
        text: String?,
        location: SosLocation?,
        nowEpochSec: Long,
        clockUncertain: Boolean,
        staleKeyset: Boolean,
        ttlSec: Long = DEFAULT_TTL_SEC,
        minPowBits: Int = DEFAULT_MIN_POW_BITS,
        msgIdOverride: ByteArray? = null,
        incidentIdOverride: ByteArray? = null,
        ackTokenOverride: ByteArray? = null,
        roundTimestamp: Boolean = true,
        seq: Long = 1L,
        actionCode: Long = 1L,
        padToBucket: Boolean = false,
    ): BuiltSos {
        require(ttlSec > 0 && ttlSec % ROUND_BUCKET_SEC == 0L && ttlSec <= MAX_TTL_SEC)
        require(headcount in 1..999)
        require(seq >= 1L && actionCode in 1L..4L)

        val keyId = CryptoUtil.deriveKeyId(crypto, districtX25519Pub)
        val msgId = msgIdOverride ?: crypto.randomBytes(16)
        val incidentId = incidentIdOverride ?: crypto.randomBytes(16)
        val ackToken = ackTokenOverride ?: crypto.randomBytes(16)
        val createdAt = if (roundTimestamp) roundCreatedAt(nowEpochSec) else nowEpochSec
        val expiresAt = createdAt + ttlSec

        val inner = LinkedHashMap<Int, Any?>()
        inner[1] = incidentId
        inner[2] = seq
        inner[3] = actionCode
        inner[4] = ackToken
        inner[5] = sosType.code.toLong()
        inner[6] = injury.code.toLong()
        inner[7] = headcount.toLong()
        if (!text.isNullOrBlank()) {
            inner[8] = text.trim().take(500)
        }
        if (location != null) {
            inner[9] = linkedMapOf(
                1 to location.latE7.toLong(),
                2 to location.lonE7.toLong(),
                3 to location.accuracyM.toLong(),
                4 to location.ageSec.toLong(),
            )
        }
        inner[10] = nowEpochSec
        inner[11] = clockUncertain
        inner[12] = staleKeyset
        inner[13] = devicePub32
        if (padToBucket) {
            val baseLen = CanonicalCbor.encode(inner).size + 68 + SEALED_BOX_OVERHEAD
            val target = listOf(512, 1024, 2048).firstOrNull { it >= baseLen + 4 }
            if (target != null) {
                inner[16] = ByteArray((target - baseLen - 4).coerceAtLeast(0))
            }
        }

        val sigInput = sosInnerSigInput(
            PROTOCOL_VERSION, domainTag, FRAME_SOS, keyId, msgId, createdAt, expiresAt, inner,
        )
        val sig = crypto.ed25519SignDetached(sigInput, devicePriv64)
        inner[15] = sig

        val innerBytes = CanonicalCbor.encode(inner)
        val sealed = crypto.cryptoBoxSeal(innerBytes, districtX25519Pub)
        val totalSize = SOS_OVERHEAD + sealed.size
        require(totalSize <= MAX_FRAME_BYTES) { "SOSFrame ($totalSize B) exceeds $MAX_FRAME_BYTES B" }

        val t0 = System.nanoTime()
        val (nonce, _) = solvePow(
            crypto, PROTOCOL_VERSION, domainTag, FRAME_SOS,
            keyId, msgId, createdAt, expiresAt, sealed, minPowBits,
        )
        val powElapsedMs = (System.nanoTime() - t0) / 1_000_000L

        val frame = ByteBuffer.allocate(totalSize).order(ByteOrder.BIG_ENDIAN).apply {
            put(PROTOCOL_VERSION.toByte())
            put(domainTag.toByte())
            put(FRAME_SOS.toByte())
            put(hopLimit.coerceIn(0, MAX_HOP_LIMIT).toByte())
            put(keyId)
            put(msgId)
            putLong(createdAt)
            putLong(expiresAt)
            putShort(sealed.size.toShort())
            put(sealed)
            putLong(nonce)
        }.array()

        val dedupHash = sosDedupHashHex(
            crypto, PROTOCOL_VERSION, domainTag, FRAME_SOS, keyId, msgId, createdAt, expiresAt, sealed,
        )
        return BuiltSos(
            frameBytes = frame,
            dedupHashHex = dedupHash,
            msgIdHex = CryptoUtil.toHex(msgId),
            ackTokenHex = CryptoUtil.toHex(ackToken),
            createdAtSec = createdAt,
            expiresAtSec = expiresAt,
            powNonce = nonce,
            powElapsedMs = powElapsedMs,
        )
    }

    /**
     * Parses fixed header ONLY (zero CBOR parsing!) and verifies PoW over the sealed packet.
     * NEVER rejects solely for wrong created_at/expires_at wall clock.
     */
    fun parseAndVerifySosHeader(
        crypto: CryptoProvider,
        frame: ByteArray,
        expectedDomain: Int,
        minPowBits: Int = DEFAULT_MIN_POW_BITS,
    ): Result<ParsedSosHeader> {
        if (frame.size < SOS_OVERHEAD + SEALED_BOX_OVERHEAD || frame.size > MAX_FRAME_BYTES) {
            return Result.failure(IllegalArgumentException("Invalid SOSFrame size: ${frame.size}"))
        }
        val version = frame[0].toInt() and 0xFF
        val domain = frame[1].toInt() and 0xFF
        val type = frame[2].toInt() and 0xFF
        val hopLimit = frame[3].toInt() and 0xFF
        if (version != PROTOCOL_VERSION || domain != expectedDomain || type != FRAME_SOS) {
            return Result.failure(IllegalArgumentException("SOSFrame header mismatch"))
        }
        val buf = ByteBuffer.wrap(frame).order(ByteOrder.BIG_ENDIAN)
        buf.position(4)
        val keyId = ByteArray(8).also { buf.get(it) }
        val msgId = ByteArray(16).also { buf.get(it) }
        val createdAt = buf.long
        val expiresAt = buf.long
        val sealedLen = buf.short.toInt() and 0xFFFF
        if (sealedLen < SEALED_BOX_OVERHEAD || SOS_OVERHEAD + sealedLen != frame.size) {
            return Result.failure(IllegalArgumentException("SOSFrame length mismatch"))
        }
        val sealed = ByteArray(sealedLen).also { buf.get(it) }
        val powNonce = buf.long

        val powHash = crypto.blake2b256(
            sosPowInput(version, domain, type, keyId, msgId, createdAt, expiresAt, sealed, powNonce),
        )
        if (CryptoUtil.leadingZeroBits(powHash) < minPowBits) {
            return Result.failure(IllegalArgumentException("Insufficient PoW"))
        }
        val dedupHex = sosDedupHashHex(
            crypto, version, domain, type, keyId, msgId, createdAt, expiresAt, sealed,
        )
        return Result.success(
            ParsedSosHeader(
                version = version,
                domainTag = domain,
                frameType = type,
                hopLimit = hopLimit,
                keyId = keyId,
                msgId = msgId,
                createdAtSec = createdAt,
                expiresAtSec = expiresAt,
                sealedPayload = sealed,
                powNonce = powNonce,
                powHash = powHash,
                dedupHashHex = dedupHex,
            ),
        )
    }

    /**
     * Opens sealed box (used by tests/control-room, NOT relays) and verifies inner Ed25519 sig
     * bound to outer envelope fields.
     */
    @Suppress("UNCHECKED_CAST")
    fun openAndVerifySosInner(
        crypto: CryptoProvider,
        parsed: ParsedSosHeader,
        districtEncPub32: ByteArray,
        districtEncPriv32: ByteArray,
    ): Result<Map<Int, Any?>> {
        if (!parsed.keyId.contentEquals(CryptoUtil.deriveKeyId(crypto, districtEncPub32))) {
            return Result.failure(IllegalArgumentException("District key_id mismatch"))
        }
        if (parsed.expiresAtSec <= parsed.createdAtSec ||
            (parsed.expiresAtSec - parsed.createdAtSec) % ROUND_BUCKET_SEC != 0L
        ) {
            return Result.failure(IllegalArgumentException("Invalid rounded TTL"))
        }
        val plaintext = crypto.cryptoBoxSealOpen(parsed.sealedPayload, districtEncPub32, districtEncPriv32)
            ?: return Result.failure(IllegalArgumentException("Sealed box decryption failed"))
        val decoded = try {
            CanonicalCbor.decodeStrict(plaintext) as? Map<Int, Any?>
        } catch (e: Exception) {
            return Result.failure(e)
        } ?: return Result.failure(IllegalArgumentException("Inner payload must be CBOR map"))

        if (decoded.keys.any { it !in 1..16 }) {
            return Result.failure(IllegalArgumentException("Unknown SOSInnerPayload key"))
        }
        val sig = decoded[15] as? ByteArray ?: return Result.failure(IllegalArgumentException("Missing sig"))
        val devPk = decoded[13] as? ByteArray ?: return Result.failure(IllegalArgumentException("Missing device_pubkey"))
        if (sig.size != 64 || devPk.size != 32) {
            return Result.failure(IllegalArgumentException("Invalid sig/pubkey size"))
        }
        val noSig = decoded.filterKeys { it != 15 }
        val sigInput = sosInnerSigInput(
            parsed.version, parsed.domainTag, parsed.frameType,
            parsed.keyId, parsed.msgId, parsed.createdAtSec, parsed.expiresAtSec, noSig,
        )
        if (!crypto.ed25519VerifyDetached(sig, sigInput, devPk)) {
            return Result.failure(IllegalArgumentException("Inner Ed25519 signature invalid"))
        }
        return Result.success(decoded)
    }

    /**
     * Parses ControlFrame fixed header, checks key_id against trustedKeys,
     * verifies Ed25519 signature over verbatim bytes BEFORE decoding CBOR.
     */
    @Suppress("UNCHECKED_CAST")
    fun parseAndVerifyControlFrame(
        crypto: CryptoProvider,
        frame: ByteArray,
        expectedDomain: Int,
        trustedKeysByIdHex: Map<String, ByteArray>,
    ): Result<ParsedControl> {
        if (frame.size < CTRL_OVERHEAD + 1 || frame.size > MAX_FRAME_BYTES) {
            return Result.failure(IllegalArgumentException("Invalid ControlFrame size"))
        }
        val version = frame[0].toInt() and 0xFF
        val domain = frame[1].toInt() and 0xFF
        val type = frame[2].toInt() and 0xFF
        val hopLimit = frame[3].toInt() and 0xFF
        if (version != PROTOCOL_VERSION || domain != expectedDomain) {
            return Result.failure(IllegalArgumentException("ControlFrame header mismatch"))
        }
        if (type != FRAME_ALERT && type != FRAME_ACK && type != FRAME_KEYSET) {
            return Result.failure(IllegalArgumentException("Unknown ControlFrame type"))
        }
        val buf = ByteBuffer.wrap(frame).order(ByteOrder.BIG_ENDIAN)
        buf.position(4)
        val keyId = ByteArray(8).also { buf.get(it) }
        val bodyLen = buf.short.toInt() and 0xFFFF
        if (bodyLen < 1 || CTRL_OVERHEAD + bodyLen != frame.size) {
            return Result.failure(IllegalArgumentException("ControlFrame length mismatch"))
        }
        val signedBody = ByteArray(bodyLen).also { buf.get(it) }
        val sig = ByteArray(64).also { buf.get(it) }

        val keyIdHex = CryptoUtil.toHex(keyId)
        val pubKey = trustedKeysByIdHex[keyIdHex]
            ?: return Result.failure(IllegalArgumentException("Unknown or revoked key_id: $keyIdHex"))

        val sigInput = ctrlSigInput(version, domain, type, keyId, signedBody)
        if (!crypto.ed25519VerifyDetached(sig, sigInput, pubKey)) {
            return Result.failure(IllegalArgumentException("ControlFrame signature invalid"))
        }

        val map = try {
            CanonicalCbor.decodeStrict(signedBody) as? Map<Int, Any?>
        } catch (e: Exception) {
            return Result.failure(e)
        } ?: return Result.failure(IllegalArgumentException("ControlFrame body must be CBOR map"))

        val dedupHex = ctrlDedupHashHex(crypto, version, domain, type, keyId, signedBody)
        return Result.success(
            ParsedControl(version, domain, type, hopLimit, keyId, signedBody, sig, dedupHex, map),
        )
    }

    fun buildControlFrame(
        crypto: CryptoProvider,
        domainTag: Int,
        frameType: Int,
        hopLimit: Int,
        signerPub32: ByteArray,
        signerPriv64: ByteArray,
        bodyMap: Map<Int, Any?>,
    ): Pair<ByteArray, String> {
        require(frameType == FRAME_ALERT || frameType == FRAME_ACK || frameType == FRAME_KEYSET)
        val keyId = CryptoUtil.deriveKeyId(crypto, signerPub32)
        val body = CanonicalCbor.encode(bodyMap)
        val total = CTRL_OVERHEAD + body.size
        require(total <= MAX_FRAME_BYTES) { "ControlFrame exceeds $MAX_FRAME_BYTES B" }
        val sig = crypto.ed25519SignDetached(
            ctrlSigInput(PROTOCOL_VERSION, domainTag, frameType, keyId, body),
            signerPriv64,
        )
        val frame = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN).apply {
            put(PROTOCOL_VERSION.toByte())
            put(domainTag.toByte())
            put(frameType.toByte())
            put(hopLimit.coerceIn(0, MAX_HOP_LIMIT).toByte())
            put(keyId)
            putShort(body.size.toShort())
            put(body)
            put(sig)
        }.array()
        val dedup = ctrlDedupHashHex(crypto, PROTOCOL_VERSION, domainTag, frameType, keyId, body)
        return frame to dedup
    }

    fun decodeAlert(parsed: ParsedControl): DecodedAlert? {
        val m = parsed.decodedMap
        return try {
            val msgId = (m[1] as? ByteArray)?.takeIf { it.size == 16 } ?: return null
            val seq = m[2] as? Long ?: return null
            val sev = AlertSeverity.fromCode((m[3] as? Long ?: return null).toInt()) ?: return null
            val created = m[4] as? Long ?: return null
            val expires = m[5] as? Long ?: return null
            val district = m[6] as? String ?: return null
            val lang = m[7] as? String ?: return null
            val title = m[8] as? String ?: return null
            val body = m[9] as? String ?: return null
            DecodedAlert(
                msgIdHex = CryptoUtil.toHex(msgId),
                alertSeq = seq,
                severity = sev,
                createdAtSec = created,
                expiresAtSec = expires,
                districtCode = district.take(32),
                lang = lang.take(8),
                title = title.take(120),
                body = body.take(1000),
                signerKeyIdHex = CryptoUtil.toHex(parsed.keyId),
            )
        } catch (_: Exception) {
            null
        }
    }

    fun decodeAck(parsed: ParsedControl): DecodedAck? {
        val m = parsed.decodedMap
        return try {
            val msgId = (m[1] as? ByteArray)?.takeIf { it.size == 16 } ?: return null
            val token = (m[2] as? ByteArray)?.takeIf { it.size == 16 } ?: return null
            val status = AckStatus.fromCode((m[3] as? Long ?: return null).toInt()) ?: return null
            val seq = m[4] as? Long ?: return null
            val issued = m[5] as? Long ?: return null
            val expires = m[6] as? Long ?: return null
            val note = (m[7] as? String)?.take(160)
            DecodedAck(
                msgIdHex = CryptoUtil.toHex(msgId),
                ackTokenHex = CryptoUtil.toHex(token),
                status = status,
                ackSeq = seq,
                issuedAtSec = issued,
                expiresAtSec = expires,
                note = note,
                signerKeyIdHex = CryptoUtil.toHex(parsed.keyId),
            )
        } catch (_: Exception) {
            null
        }
    }

    @Suppress("UNCHECKED_CAST")
    fun decodeKeyset(parsed: ParsedControl): DecodedKeyset? {
        val m = parsed.decodedMap
        return try {
            val msgId = (m[1] as? ByteArray)?.takeIf { it.size == 16 } ?: return null
            val seq = m[2] as? Long ?: return null
            val issued = m[3] as? Long ?: return null
            val expires = m[4] as? Long ?: return null
            val rawKeys = m[5] as? List<Map<Int, Any?>> ?: return null
            val rawRevoked = m[6] as? List<ByteArray> ?: return null
            val entries = rawKeys.map { e ->
                DistrictKeyRecord(
                    keyIdHex = CryptoUtil.toHex((e[1] as ByteArray).also { require(it.size == 8) }),
                    encX25519Pub = (e[2] as ByteArray).also { require(it.size == 32) },
                    signEd25519Pub = (e[3] as ByteArray).also { require(it.size == 32) },
                    notBeforeSec = e[4] as Long,
                    notAfterSec = e[5] as Long,
                    districtCode = e[6] as String,
                )
            }
            val revoked = rawRevoked.map {
                require(it.size == 8)
                CryptoUtil.toHex(it)
            }.toSet()
            DecodedKeyset(CryptoUtil.toHex(msgId), seq, issued, expires, entries, revoked)
        } catch (_: Exception) {
            null
        }
    }

    // --- Transport sync packets (domain-isolated) ---

    fun encodeSyncSummary(hashes: List<String>, domainTag: Int): ByteArray =
        encodeHashList(FRAME_SYNC_SUMMARY, hashes, domainTag)

    fun encodeSyncRequest(hashes: List<String>, domainTag: Int): ByteArray =
        encodeHashList(FRAME_SYNC_REQUEST, hashes, domainTag)

    fun encodeReceipt(dedupHashHex: String, domainTag: Int): ByteArray {
        val h = CryptoUtil.fromHex(dedupHashHex)
        require(h.size == 32)
        return ByteBuffer.allocate(35).order(ByteOrder.BIG_ENDIAN).apply {
            put(PROTOCOL_VERSION.toByte())
            put(domainTag.toByte())
            put(FRAME_RECEIPT.toByte())
            put(h)
        }.array()
    }

    fun decodeHashList(bytes: ByteArray): List<String>? {
        if (bytes.size < 5) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        buf.position(3)
        val count = buf.short.toInt() and 0xFFFF
        if (count > MAX_HASHES_PER_SYNC_FRAME || 5 + count * 32 != bytes.size) return null
        val tmp = ByteArray(32)
        return List(count) {
            buf.get(tmp)
            CryptoUtil.toHex(tmp)
        }
    }

    private fun encodeHashList(frameType: Int, hashes: List<String>, domainTag: Int): ByteArray {
        val capped = hashes.take(MAX_HASHES_PER_SYNC_FRAME)
        val buf = ByteBuffer.allocate(5 + capped.size * 32).order(ByteOrder.BIG_ENDIAN)
        buf.put(PROTOCOL_VERSION.toByte())
        buf.put(domainTag.toByte())
        buf.put(frameType.toByte())
        buf.putShort(capped.size.toShort())
        for (hex in capped) {
            val b = CryptoUtil.fromHex(hex)
            require(b.size == 32)
            buf.put(b)
        }
        return buf.array()
    }

    // --- Hashing & signing inputs ---

    fun sosDedupHashHex(
        crypto: CryptoProvider,
        version: Int,
        domainTag: Int,
        frameType: Int,
        keyId: ByteArray,
        msgId: ByteArray,
        createdAt: Long,
        expiresAt: Long,
        sealedPayload: ByteArray,
    ): String {
        val size = PREFIX_SOS_DEDUP.size + 3 + 8 + 16 + 16 + 2 + sealedPayload.size
        val buf = ByteBuffer.allocate(size).order(ByteOrder.BIG_ENDIAN).apply {
            put(PREFIX_SOS_DEDUP)
            put(version.toByte())
            put(domainTag.toByte())
            put(frameType.toByte())
            put(keyId)
            put(msgId)
            putLong(createdAt)
            putLong(expiresAt)
            putShort(sealedPayload.size.toShort())
            put(sealedPayload)
        }
        return CryptoUtil.toHex(crypto.blake2b256(buf.array()))
    }

    fun ctrlDedupHashHex(
        crypto: CryptoProvider,
        version: Int,
        domainTag: Int,
        frameType: Int,
        keyId: ByteArray,
        signedBody: ByteArray,
    ): String {
        val size = PREFIX_CTRL_DEDUP.size + 3 + 8 + 2 + signedBody.size
        val buf = ByteBuffer.allocate(size).order(ByteOrder.BIG_ENDIAN).apply {
            put(PREFIX_CTRL_DEDUP)
            put(version.toByte())
            put(domainTag.toByte())
            put(frameType.toByte())
            put(keyId)
            putShort(signedBody.size.toShort())
            put(signedBody)
        }
        return CryptoUtil.toHex(crypto.blake2b256(buf.array()))
    }

    private fun sosInnerSigInput(
        version: Int,
        domainTag: Int,
        frameType: Int,
        keyId: ByteArray,
        msgId: ByteArray,
        createdAt: Long,
        expiresAt: Long,
        innerNoSig: Map<Int, Any?>,
    ): ByteArray {
        val cbor = CanonicalCbor.encode(innerNoSig)
        return ByteBuffer.allocate(PREFIX_SOS_INNER.size + 3 + 8 + 16 + 16 + cbor.size)
            .order(ByteOrder.BIG_ENDIAN)
            .apply {
                put(PREFIX_SOS_INNER)
                put(version.toByte())
                put(domainTag.toByte())
                put(frameType.toByte())
                put(keyId)
                put(msgId)
                putLong(createdAt)
                putLong(expiresAt)
                put(cbor)
            }.array()
    }

    private fun sosPowInput(
        version: Int,
        domainTag: Int,
        frameType: Int,
        keyId: ByteArray,
        msgId: ByteArray,
        createdAt: Long,
        expiresAt: Long,
        sealedPayload: ByteArray,
        powNonce: Long,
    ): ByteArray {
        val size = PREFIX_POW.size + 3 + 8 + 16 + 16 + 2 + sealedPayload.size + 8
        return ByteBuffer.allocate(size).order(ByteOrder.BIG_ENDIAN).apply {
            put(PREFIX_POW)
            put(version.toByte())
            put(domainTag.toByte())
            put(frameType.toByte())
            put(keyId)
            put(msgId)
            putLong(createdAt)
            putLong(expiresAt)
            putShort(sealedPayload.size.toShort())
            put(sealedPayload)
            putLong(powNonce)
        }.array()
    }

    private fun ctrlSigInput(
        version: Int,
        domainTag: Int,
        frameType: Int,
        keyId: ByteArray,
        signedBody: ByteArray,
    ): ByteArray {
        return ByteBuffer.allocate(PREFIX_CTRL_SIG.size + 3 + 8 + 2 + signedBody.size)
            .order(ByteOrder.BIG_ENDIAN)
            .apply {
                put(PREFIX_CTRL_SIG)
                put(version.toByte())
                put(domainTag.toByte())
                put(frameType.toByte())
                put(keyId)
                putShort(signedBody.size.toShort())
                put(signedBody)
            }.array()
    }

    private fun solvePow(
        crypto: CryptoProvider,
        version: Int,
        domainTag: Int,
        frameType: Int,
        keyId: ByteArray,
        msgId: ByteArray,
        createdAt: Long,
        expiresAt: Long,
        sealedPayload: ByteArray,
        minBits: Int,
    ): Pair<Long, ByteArray> {
        var nonce = 0L
        while (true) {
            val digest = crypto.blake2b256(
                sosPowInput(version, domainTag, frameType, keyId, msgId, createdAt, expiresAt, sealedPayload, nonce),
            )
            if (CryptoUtil.leadingZeroBits(digest) >= minBits) {
                return nonce to digest
            }
            nonce++
        }
    }
}
