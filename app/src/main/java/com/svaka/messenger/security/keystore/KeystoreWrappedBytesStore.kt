package com.svaka.messenger.security.keystore

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Generic Keystore AES-256-GCM wrapped byte store (single file under app-private storage).
 * File format: `ivLen`(1B) || `iv` || `ciphertext+tag`. Used for small software-key material
 * that must survive process restarts but never be stored in plaintext (e.g. the Ed25519
 * transport seed). Key material itself never leaves AndroidKeyStore.
 */
class KeystoreWrappedBytesStore(
    dir: File,
    private val fileName: String,
    private val alias: String,
    private val keyStore: KeyStore? = null,
    private val wrapKeyOverride: (() -> SecretKey)? = null,
) {
    private val file = File(dir, fileName).apply { parentFile?.mkdirs() }

    fun save(bytes: ByteArray) {
        require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES) { "wrapped blob size out of bounds" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
        val ct = cipher.doFinal(bytes)
        val tmp = File(file.parentFile, ".$fileName.tmp")
        tmp.writeBytes(byteArrayOf(cipher.iv.size.toByte()) + cipher.iv + ct)
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw IllegalStateException("failed to persist wrapped key blob atomically")
        }
    }

    fun load(): ByteArray? {
        if (!file.isFile) return null
        val raw = file.readBytes()
        if (raw.size < 1 + 12 + 17) return null
        val ivLen = raw[0].toInt() and 0xff
        if (ivLen != 12 || raw.size < 1 + ivLen + 17) return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, raw.copyOfRange(1, 1 + ivLen)))
        return cipher.doFinal(raw.copyOfRange(1 + ivLen, raw.size))
    }

    fun exists(): Boolean = file.isFile

    fun delete() {
        file.delete()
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

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val MAX_BYTES = 64 * 1024
    }
}
