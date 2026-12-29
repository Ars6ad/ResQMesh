package org.resqmesh.app.crypto

import org.resqmesh.app.protocol.AlertSeverity
import org.resqmesh.app.protocol.InjuryLevel
import org.resqmesh.app.protocol.ResQMeshFrames
import org.resqmesh.app.protocol.SosType

/**
 * DEBUG-ONLY synthetic test signer matching public test seeds in protocol/vectors/phase3_vectors.json.
 * NEVER compiled into release builds.
 */
object DebugTestControlSignerProvider {
    fun get(): DebugTestControlSigner = RealDebugTestControlSigner
}

private object RealDebugTestControlSigner : DebugTestControlSigner {
    override val isAvailable: Boolean = true

    // Public synthetic TEST-ONLY seeds matching protocol/generate_vectors.py
    private val LIVE_DIST_SIGN_SEED = CryptoUtil.fromHex("22".repeat(32))
    private val PRACTICE_DIST_SIGN_SEED = CryptoUtil.fromHex("55".repeat(32))

    override fun buildTestAlert(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, seq: Long): ByteArray {
        val seed = if (domainTag == ResQMeshFrames.DOMAIN_PRACTICE) PRACTICE_DIST_SIGN_SEED else LIVE_DIST_SIGN_SEED
        val (pub, priv) = crypto.ed25519KeyPairFromSeed(seed)
        val now = ResQMeshFrames.roundCreatedAt(System.currentTimeMillis() / 1000L)
        val label = if (domainTag == ResQMeshFrames.DOMAIN_PRACTICE) "PRACTICE" else "LIVE"
        val body = linkedMapOf<Int, Any?>(
            1 to crypto.randomBytes(16),
            2 to seq,
            3 to AlertSeverity.CRITICAL.code.toLong(),
            4 to now,
            5 to now + 6L * 3600L,
            6 to if (domainTag == ResQMeshFrames.DOMAIN_PRACTICE) "PRACTICE-DEMO" else "COASTAL-EAST",
            7 to "en",
            8 to "[$label TEST] Cyclone Warning #$seq",
            9 to "Synthetic signed alert for Phase 3 verification. Call 112 in real emergencies.",
        )
        return ResQMeshFrames.buildControlFrame(
            crypto, domainTag, ResQMeshFrames.FRAME_ALERT, hopLimit, pub, priv, body,
        ).first
    }

    override fun buildForgedAlert(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, seq: Long): ByteArray {
        val valid = buildTestAlert(crypto, domainTag, hopLimit, seq)
        // Flip 1 bit in signature (last byte)
        return valid.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte() }
    }

    override fun buildTestAck(crypto: CryptoProvider, domainTag: Int, hopLimit: Int, ackTokenHex: String): ByteArray {
        val seed = if (domainTag == ResQMeshFrames.DOMAIN_PRACTICE) PRACTICE_DIST_SIGN_SEED else LIVE_DIST_SIGN_SEED
        val (pub, priv) = crypto.ed25519KeyPairFromSeed(seed)
        val now = ResQMeshFrames.roundCreatedAt(System.currentTimeMillis() / 1000L)
        val body = linkedMapOf<Int, Any?>(
            1 to crypto.randomBytes(16),
            2 to CryptoUtil.fromHex(ackTokenHex),
            3 to 3L, // RECEIVED
            4 to 1L,
            5 to now,
            6 to now + 72L * 3600L,
            7 to "Synthetic Phase 3 signed ACK",
        )
        return ResQMeshFrames.buildControlFrame(
            crypto, domainTag, ResQMeshFrames.FRAME_ACK, hopLimit, pub, priv, body,
        ).first
    }

    override fun buildBadPowSos(
        crypto: CryptoProvider,
        domainTag: Int,
        districtEncPub: ByteArray,
        devicePub32: ByteArray,
        devicePriv64: ByteArray,
    ): ByteArray {
        val built = ResQMeshFrames.buildSosFrame(
            crypto = crypto,
            domainTag = domainTag,
            hopLimit = 3,
            districtX25519Pub = districtEncPub,
            devicePub32 = devicePub32,
            devicePriv64 = devicePriv64,
            sosType = SosType.OTHER,
            injury = InjuryLevel.UNKNOWN,
            headcount = 1,
            text = "Bad PoW test",
            location = null,
            nowEpochSec = System.currentTimeMillis() / 1000L,
            clockUncertain = false,
            staleKeyset = false,
        )
        // Corrupt pow_nonce (last byte) so PoW check rejects it.
        return built.frameBytes.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
    }
}
