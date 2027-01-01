package com.svaka.messenger.security.biometric

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import com.svaka.messenger.security.keystore.KeystoreException
import java.io.ByteArrayOutputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class BiometricKeyInvalidatedException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/** Encoded biometric-wrapped vault key material. */
data class SealedVaultKey(val iv: ByteArray, val ciphertext: ByteArray) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SealedVaultKey) return false
        return iv.contentEquals(other.iv) && ciphertext.contentEquals(other.ciphertext)
    }

    override fun hashCode(): Int = 31 * iv.contentHashCode() + ciphertext.contentHashCode()
}

object BiometricVaultSealer {
    private const val MAGIC = "SVBK1"
    const val IV_BYTES = 12
    const val TAG_BYTES = 16
    const val MAX_KEYSET_BYTES = 64 * 1024
    val AAD: ByteArray = "SVAKA/v1/vault-biometric-wrap\u0000".toByteArray(Charsets.US_ASCII)

    /** Encrypts with an initialized ENCRYPT_MODE AES/GCM cipher (CryptoObject authenticated). */
    fun sealWithCipher(cipher: Cipher, vaultEnvelopeKeyset: ByteArray): SealedVaultKey {
        require(vaultEnvelopeKeyset.isNotEmpty() && vaultEnvelopeKeyset.size <= MAX_KEYSET_BYTES) { "vault keyset length out of bounds" }
        val iv = cipher.iv
        require(iv != null && iv.size == IV_BYTES) { "unexpected GCM IV length" }
        cipher.updateAAD(AAD)
        val ct = cipher.doFinal(vaultEnvelopeKeyset)
        require(ct.size >= TAG_BYTES + 1) { "ciphertext too short" }
        return SealedVaultKey(iv.copyOf(), ct)
    }

    /** Decrypts with an initialized DECRYPT_MODE AES/GCM cipher. Caller must zeroize result. */
    fun openWithCipher(cipher: Cipher, sealed: SealedVaultKey): ByteArray {
        require(sealed.iv.size == IV_BYTES) { "invalid GCM IV length" }
        require(sealed.ciphertext.size in (TAG_BYTES + 1)..(MAX_KEYSET_BYTES + TAG_BYTES)) { "sealed vault key length out of bounds" }
        cipher.updateAAD(AAD)
        return try {
            cipher.doFinal(sealed.ciphertext)
        } catch (e: Exception) {
            throw BiometricKeyInvalidatedException("vault key unwrap failed; biometric key may be invalidated", e)
        }
    }

    fun encode(sealed: SealedVaultKey): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(MAGIC.toByteArray(Charsets.US_ASCII))
        out.write(sealed.iv.size)
        out.write(sealed.iv)
        out.write(sealed.ciphertext)
        return out.toByteArray()
    }

    fun decode(bytes: ByteArray): SealedVaultKey {
        require(bytes.size >= MAGIC.length + 1 + IV_BYTES + TAG_BYTES + 1) { "sealed vault key too short" }
        require(String(bytes, 0, MAGIC.length, Charsets.US_ASCII) == MAGIC) { "bad sealed vault key magic" }
        val ivLen = bytes[MAGIC.length].toInt() and 0xff
        require(ivLen == IV_BYTES) { "bad sealed vault key IV length" }
        val start = MAGIC.length + 1
        val iv = bytes.copyOfRange(start, start + IV_BYTES)
        val ct = bytes.copyOfRange(start + IV_BYTES, bytes.size)
        require(ct.size in (TAG_BYTES + 1)..(MAX_KEYSET_BYTES + TAG_BYTES)) { "sealed vault key ciphertext length out of bounds" }
        return SealedVaultKey(iv, ct)
    }
}

/**
 * Biometric-bound AES-256-GCM Keystore key protecting the Vault Envelope private keyset
 * (productmap FF-03, UC-10, NFR-SEC-04).
 *
 * The key requires `BIOMETRIC_STRONG` per use (`CryptoObject(Cipher)` via BiometricPrompt) and is
 * invalidated by new biometric enrollment. Key material is non-exportable; this class never
 * stores raw keys. On physical devices, instrumented tests assert non-exportability.
 */
class VaultBiometricKeyManager(
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) },
    private val algorithm: String = KeyProperties.KEY_ALGORITHM_AES,
    private val provider: String = ANDROID_KEYSTORE,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) {
    fun ensureKey(alias: String = DEFAULT_ALIAS): Boolean {
        validateAlias(alias)
        if (keyStore.containsAlias(alias)) return false
        if (sdkInt < Build.VERSION_CODES.R) throw KeystoreException("biometric vault key requires API 30+")
        val generator = KeyGenerator.getInstance(algorithm, provider)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setRandomizedEncryptionRequired(true)
            .build()
        try {
            generator.init(spec)
            generator.generateKey()
        } catch (e: Exception) {
            deleteKey(alias)
            throw KeystoreException("biometric vault key generation failed", e)
        }
        return true
    }

    /** Initializes Cipher for BiometricPrompt.CryptoObject at enrollment/re-wrap time. */
    fun initEncryptCipher(alias: String = DEFAULT_ALIAS): Cipher {
        validateAlias(alias)
        val key = loadKey(alias)
        return try {
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        } catch (e: Exception) {
            throw mapKeyException(e)
        }
    }

    /** Initializes Cipher for BiometricPrompt.CryptoObject at unlock time. */
    fun initDecryptCipher(sealed: SealedVaultKey, alias: String = DEFAULT_ALIAS): Cipher {
        validateAlias(alias)
        require(sealed.iv.size == BiometricVaultSealer.IV_BYTES) { "invalid GCM IV length" }
        val key = loadKey(alias)
        return try {
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed.iv))
            }
        } catch (e: Exception) {
            throw mapKeyException(e)
        }
    }

    fun sealAfterAuthentication(cipher: Cipher, vaultEnvelopeKeyset: ByteArray): ByteArray =
        BiometricVaultSealer.encode(BiometricVaultSealer.sealWithCipher(cipher, vaultEnvelopeKeyset))

    fun openAfterAuthentication(cipher: Cipher, encodedSealed: ByteArray): ByteArray =
        BiometricVaultSealer.openWithCipher(cipher, BiometricVaultSealer.decode(encodedSealed))

    fun containsKey(alias: String = DEFAULT_ALIAS): Boolean = keyStore.containsAlias(alias)

    fun deleteKey(alias: String = DEFAULT_ALIAS) {
        validateAlias(alias)
        try {
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        } catch (_: Exception) {
        }
    }

    private fun loadKey(alias: String): SecretKey {
        val key = try {
            keyStore.getKey(alias, null) as? SecretKey
        } catch (e: Exception) {
            throw mapKeyException(e)
        }
        return key ?: throw KeystoreException("missing biometric vault key for alias $alias")
    }

    private fun mapKeyException(e: Exception): RuntimeException {
        var cause: Throwable? = e
        while (cause != null) {
            if (cause is KeyPermanentlyInvalidatedException) {
                return BiometricKeyInvalidatedException("E-5002 biometric vault key permanently invalidated", e)
            }
            cause = cause.cause
        }
        return KeystoreException("biometric vault cipher init failed: ${e.javaClass.simpleName}", e)
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_ALIAS = "svaka.vault.biometric.v1"
        private val ALIAS_PATTERN = Regex("^[A-Za-z0-9._-]{1,64}$")

        fun validateAlias(alias: String) {
            require(ALIAS_PATTERN.matches(alias)) { "invalid biometric key alias" }
        }
    }
}
