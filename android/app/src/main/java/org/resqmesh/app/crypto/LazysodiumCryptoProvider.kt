package org.resqmesh.app.crypto

import com.goterl.lazysodium.LazySodium
import com.goterl.lazysodium.interfaces.Box
import com.goterl.lazysodium.interfaces.Sign

/**
 * Production & test implementation backed by libsodium 1.0.20 via Lazysodium 5.2.0.
 */
class LazysodiumCryptoProvider(
    private val sodium: LazySodium,
) : CryptoProvider {

    override fun blake2b256(input: ByteArray): ByteArray {
        val out = ByteArray(32)
        val ok = sodium.cryptoGenericHash(out, out.size, input, input.size.toLong())
        check(ok) { "crypto_generichash failed" }
        return out
    }

    override fun cryptoBoxSeal(message: ByteArray, recipientPubKey32: ByteArray): ByteArray {
        require(recipientPubKey32.size == Box.PUBLICKEYBYTES) { "Expected 32-byte X25519 pubkey" }
        val cipher = ByteArray(message.size + Box.SEALBYTES)
        val ok = sodium.cryptoBoxSeal(cipher, message, message.size.toLong(), recipientPubKey32)
        check(ok) { "crypto_box_seal failed" }
        return cipher
    }

    override fun cryptoBoxSealOpen(
        sealed: ByteArray,
        recipientPubKey32: ByteArray,
        recipientPrivKey32: ByteArray,
    ): ByteArray? {
        if (sealed.size < Box.SEALBYTES) return null
        val plain = ByteArray(sealed.size - Box.SEALBYTES)
        val ok = sodium.cryptoBoxSealOpen(
            plain,
            sealed,
            sealed.size.toLong(),
            recipientPubKey32,
            recipientPrivKey32,
        )
        return if (ok) plain else null
    }

    override fun ed25519KeyPairFromSeed(seed32: ByteArray): Pair<ByteArray, ByteArray> {
        require(seed32.size == Sign.SEEDBYTES) { "Expected 32-byte Ed25519 seed" }
        val pub = ByteArray(Sign.PUBLICKEYBYTES)
        val priv = ByteArray(Sign.SECRETKEYBYTES)
        val ok = sodium.cryptoSignSeedKeypair(pub, priv, seed32)
        check(ok) { "crypto_sign_seed_keypair failed" }
        return pub to priv
    }

    override fun ed25519SignDetached(message: ByteArray, privKey64: ByteArray): ByteArray {
        require(privKey64.size == Sign.SECRETKEYBYTES) { "Expected 64-byte Ed25519 secret key" }
        val sig = ByteArray(Sign.BYTES)
        val ok = sodium.cryptoSignDetached(sig, message, message.size.toLong(), privKey64)
        check(ok) { "crypto_sign_detached failed" }
        return sig
    }

    override fun ed25519VerifyDetached(sig64: ByteArray, message: ByteArray, pubKey32: ByteArray): Boolean {
        if (sig64.size != Sign.BYTES || pubKey32.size != Sign.PUBLICKEYBYTES) return false
        return sodium.cryptoSignVerifyDetached(sig64, message, message.size, pubKey32)
    }

    override fun randomBytes(count: Int): ByteArray = sodium.randomBytesBuf(count)
}
