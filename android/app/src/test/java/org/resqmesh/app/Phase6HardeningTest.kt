package org.resqmesh.app

import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.resqmesh.app.crypto.LazysodiumCryptoProvider
import org.resqmesh.app.protocol.InjuryLevel
import org.resqmesh.app.protocol.ResQMeshFrames
import org.resqmesh.app.protocol.SosType

class Phase6HardeningTest {

    private val lazySodium = LazySodiumJava(SodiumJava())
    private val crypto = LazysodiumCryptoProvider(lazySodium)

    @Test
    fun paddedSosAlignsNearFixedBucketAndVerifies() {
        val boxKp = lazySodium.cryptoBoxKeypair()
        val encPub = boxKp.publicKey.asBytes
        val encPriv = boxKp.secretKey.asBytes
        val (devPub, devPriv) = crypto.ed25519KeyPairFromSeed(crypto.randomBytes(32))

        val shortBuilt = ResQMeshFrames.buildSosFrame(
            crypto = crypto,
            domainTag = ResQMeshFrames.DOMAIN_LIVE,
            hopLimit = 3,
            districtX25519Pub = encPub,
            devicePub32 = devPub,
            devicePriv64 = devPriv,
            sosType = SosType.SAFE,
            injury = InjuryLevel.NONE,
            headcount = 1,
            text = "I am safe",
            location = null,
            nowEpochSec = 1_766_970_100L,
            clockUncertain = false,
            staleKeyset = false,
            seq = 2L,
            actionCode = 4L,
            padToBucket = true,
        )
        // Outer SOSFrame overhead is 54 B; inner sealed payload targets 512 B bucket (~512 B ± 4 B header variance)
        val parsed = ResQMeshFrames.parseAndVerifySosHeader(
            crypto, shortBuilt.frameBytes, ResQMeshFrames.DOMAIN_LIVE,
        ).getOrThrow()
        assertTrue(
            "Expected sealed payload near 512 B bucket, got ${parsed.sealedPayload.size}",
            parsed.sealedPayload.size in 504..520,
        )

        val opened = ResQMeshFrames.openAndVerifySosInner(crypto, parsed, encPub, encPriv).getOrThrow()
        assertEquals(2L, opened[2])
        assertEquals(4L, opened[3]) // SAFE
        assertEquals("I am safe", opened[8])
        assertTrue(opened.containsKey(16))
    }
}
