package org.resqmesh.app.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps the device's libsodium Ed25519 seed using a direct Android Keystore AES-256-GCM key.
 * Intentionally avoids deprecated androidx.security:security-crypto (see ADR-0004).
 * Keeps separate device seeds for LIVE vs PRACTICE modes.
 */
class AndroidKeystoreKeyVault(
    context: Context,
    private val crypto: CryptoProvider,
) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadOrCreateDeviceKeyPair(isPractice: Boolean): Pair<ByteArray, ByteArray> {
        val prefKey = if (isPractice) KEY_PRACTICE_SEED else KEY_LIVE_SEED
        val existingWrapped = prefs.getString(prefKey, null)
        val seed32 = if (existingWrapped != null) {
            unwrap(Base64.decode(existingWrapped, Base64.NO_WRAP))
                ?: createAndStoreSeed(prefKey)
        } else {
            createAndStoreSeed(prefKey)
        }
        return try {
            crypto.ed25519KeyPairFromSeed(seed32)
        } finally {
            seed32.fill(0)
        }
    }

    fun isHardwareBacked(): Boolean {
        return try {
            val key = getOrCreateMasterKey()
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                    info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            } else {
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun createAndStoreSeed(prefKey: String): ByteArray {
        val seed = crypto.randomBytes(32)
        val wrapped = wrap(seed)
        prefs.edit().putString(prefKey, Base64.encodeToString(wrapped, Base64.NO_WRAP)).apply()
        return seed
    }

    private fun wrap(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        return byteArrayOf(iv.size.toByte()) + iv + ct
    }

    private fun unwrap(blob: ByteArray): ByteArray? {
        return try {
            if (blob.size < 2) return null
            val ivLen = blob[0].toInt() and 0xFF
            if (blob.size <= 1 + ivLen) return null
            val iv = blob.copyOfRange(1, 1 + ivLen)
            val ct = blob.copyOfRange(1 + ivLen, blob.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
            cipher.doFinal(ct)
        } catch (_: Exception) {
            null
        }
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(MASTER_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            MASTER_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val MASTER_KEY_ALIAS = "resqmesh_device_seed_wrap_v1"
        private const val PREFS_NAME = "resqmesh_wrapped_keys"
        private const val KEY_LIVE_SEED = "live_ed25519_seed_wrapped"
        private const val KEY_PRACTICE_SEED = "practice_ed25519_seed_wrapped"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
