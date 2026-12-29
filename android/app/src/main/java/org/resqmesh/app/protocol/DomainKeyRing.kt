package org.resqmesh.app.protocol

import org.resqmesh.app.crypto.CryptoProvider
import org.resqmesh.app.crypto.CryptoUtil
import org.resqmesh.app.crypto.PinnedTestPublicKeys

/**
 * Holds pinned Root key + active/revoked District keys for one isolated domain (LIVE or PRACTICE).
 * Enforces monotonic keyset_seq (anti-rollback).
 * Never blocks SOS creation if a district key is expired — sets staleKeyset = true instead.
 */
class DomainKeyRing(
    val domainTag: Int,
    private val crypto: CryptoProvider,
    rootEd25519Pub: ByteArray,
    initialEncPub: ByteArray,
    initialSignPub: ByteArray,
    initialNotAfterSec: Long,
) {
    val rootKeyIdHex: String = CryptoUtil.toHex(CryptoUtil.deriveKeyId(crypto, rootEd25519Pub))
    val rootKeysMap: Map<String, ByteArray> = mapOf(rootKeyIdHex to rootEd25519Pub)

    private var currentKeysetSeq: Long = 0L
    private val revokedKeyIds = mutableSetOf<String>()
    private val activeDistricts = mutableMapOf<String, DistrictKeyRecord>()

    init {
        val signIdHex = CryptoUtil.toHex(CryptoUtil.deriveKeyId(crypto, initialSignPub))
        activeDistricts[signIdHex] = DistrictKeyRecord(
            keyIdHex = CryptoUtil.toHex(CryptoUtil.deriveKeyId(crypto, initialEncPub)),
            encX25519Pub = initialEncPub,
            signEd25519Pub = initialSignPub,
            notBeforeSec = 0L,
            notAfterSec = initialNotAfterSec,
            districtCode = if (domainTag == ResQMeshFrames.DOMAIN_PRACTICE) "PRACTICE-DEMO" else "COASTAL-EAST",
        )
    }

    @Synchronized
    fun trustedDistrictSigningKeys(): Map<String, ByteArray> {
        return activeDistricts
            .filterKeys { it !in revokedKeyIds }
            .mapValues { it.value.signEd25519Pub }
    }

    @Synchronized
    fun activeDistrictEncryptionKey(nowEpochSec: Long): Pair<ByteArray, Boolean> {
        val candidate = activeDistricts.values
            .filter { it.keyIdHex !in revokedKeyIds }
            .maxByOrNull { it.notAfterSec }
            ?: error("No district encryption key available")
        val isStale = nowEpochSec > candidate.notAfterSec
        return candidate.encX25519Pub to isStale
    }

    @Synchronized
    fun applyKeyset(keyset: DecodedKeyset): Boolean {
        if (keyset.keysetSeq <= currentKeysetSeq) return false // Anti-rollback
        currentKeysetSeq = keyset.keysetSeq
        revokedKeyIds.addAll(keyset.revokedKeyIdsHex)
        for (entry in keyset.districtKeys) {
            if (entry.keyIdHex !in revokedKeyIds) {
                val signIdHex = CryptoUtil.toHex(CryptoUtil.deriveKeyId(crypto, entry.signEd25519Pub))
                if (signIdHex !in revokedKeyIds) {
                    activeDistricts[signIdHex] = entry
                }
            }
        }
        return true
    }

    @Synchronized
    fun keysetSeq(): Long = currentKeysetSeq

    companion object {
        fun forLive(crypto: CryptoProvider): DomainKeyRing = DomainKeyRing(
            domainTag = ResQMeshFrames.DOMAIN_LIVE,
            crypto = crypto,
            rootEd25519Pub = CryptoUtil.fromHex(PinnedTestPublicKeys.LIVE_ROOT_ED25519_PUB_HEX),
            initialEncPub = CryptoUtil.fromHex(PinnedTestPublicKeys.LIVE_DISTRICT_ENC_X25519_PUB_HEX),
            initialSignPub = CryptoUtil.fromHex(PinnedTestPublicKeys.LIVE_DISTRICT_SIGN_ED25519_PUB_HEX),
            initialNotAfterSec = 1_893_456_000L, // 2030-01-01 synthetic test expiry
        )

        fun forPractice(crypto: CryptoProvider): DomainKeyRing = DomainKeyRing(
            domainTag = ResQMeshFrames.DOMAIN_PRACTICE,
            crypto = crypto,
            rootEd25519Pub = CryptoUtil.fromHex(PinnedTestPublicKeys.PRACTICE_ROOT_ED25519_PUB_HEX),
            initialEncPub = CryptoUtil.fromHex(PinnedTestPublicKeys.PRACTICE_DISTRICT_ENC_X25519_PUB_HEX),
            initialSignPub = CryptoUtil.fromHex(PinnedTestPublicKeys.PRACTICE_DISTRICT_SIGN_ED25519_PUB_HEX),
            initialNotAfterSec = 1_893_456_000L,
        )
    }
}
