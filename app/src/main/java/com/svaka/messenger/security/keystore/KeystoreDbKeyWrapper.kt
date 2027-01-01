package com.svaka.messenger.security.keystore

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Protects the random 32-byte SQLCipher raw database key under a non-biometric AndroidKeyStore
 * AES-256-GCM key (`svaka.db.key.wrap`) so Standard Mode background sync can open SQLCipher without
 * user interaction (FF-03), while key material stays non-exportable inside Keystore.
 * Stored file format: `"SVKDBK1"`(7B) || `ivLen`(1B) || `iv` || `ciphertext+tag`.
 * [getOrCreateRawKey] returns a fresh copy — caller must zeroize after `openEncrypted`.
 */
class KeystoreDbKeyWrapper(
    private val dir: File,
    private val keyStore: KeyStore? = null,
    private val alias: String = DEFAULT_ALIAS,
    private val encryptWithKey: (SecretKey, ByteArray) -> Pair<ByteArray, ByteArray> = { key, plain ->
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key)
        Pair(c.iv, c.doFinal(plain))
    },
    private val wrapKeyOverride: (() -> SecretKey)? = null,
    private val decryptWithKey: (SecretKey, ByteArray, ByteArray) -> ByteArray = { key, iv, ct ->
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        c.doFinal(ct)
    },
) {
    fun hasWrappedKey(): Boolean = File(dir, FILE_NAME).isFile

    @Synchronized
    fun getOrCreateRawKey(): ByteArray {
        dir.mkdirs()
        val f = File(dir, FILE_NAME)
        if (f.isFile) {
            val raw = f.readBytes()
            require(raw.size > MAGIC.size + 2 && raw.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) { "corrupt DB key wrapper file" }
            val ivLen = raw[MAGIC.size].toInt() and 0xff
            require(ivLen == 12 && raw.size >= MAGIC.size + 1 + ivLen + 17) { "bad DB key wrapper iv length" }
            val iv = raw.copyOfRange(MAGIC.size + 1, MAGIC.size + 1 + ivLen)
            val ct = raw.copyOfRange(MAGIC.size + 1 + ivLen, raw.size)
            val plain = decryptWithKey(wrapKey(), iv, ct)
            require(plain.size == KEY_BYTES) { "unwrapped DB key has wrong length" }
            return plain
        }
        val raw = ByteArray(KEY_BYTES).also { SecureRandom().nextBytes(it) }
        val (iv, ct) = try {
            encryptWithKey(wrapKey(), raw)
        } catch (e: Exception) {
            raw.fill(0)
            throw e
        }
        val tmp = File(dir, ".$FILE_NAME.tmp")
        tmp.writeBytes(MAGIC + byteArrayOf(iv.size.toByte()) + iv + ct)
        if (!tmp.renameTo(f)) {
            tmp.delete()
            raw.fill(0)
            throw IllegalStateException("failed to persist wrapped DB key atomically")
        }
        return raw
    }

    // Lazy so constructing the wrapper (app startup) never touches the Keystore provider.
    private val lazyKeyStore: KeyStore by lazy {
        keyStore ?: KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    private fun actualKeyStore(): KeyStore = lazyKeyStore

    private fun wrapKey(): SecretKey {
        wrapKeyOverride?.let { return it.invoke() }
        (actualKeyStore().getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(false)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return gen.generateKey()
    }

    /** Destroys wrapped DB key file — paired with Keystore key deletion on emergency local wipe. */
    fun destroyWrappedKeyFile(): Boolean = File(dir, FILE_NAME).delete()

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_ALIAS = "svaka.db.key.wrap"
        const val KEY_BYTES = 32
        const val FILE_NAME = "sqlcipher_db_key.wrapped"
        val MAGIC: ByteArray = "SVKDBK1".toByteArray(Charsets.US_ASCII)
    }
}
