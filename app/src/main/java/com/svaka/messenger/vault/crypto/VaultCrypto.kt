package com.svaka.messenger.vault.crypto

import com.google.crypto.tink.Aead
import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.StreamingAead
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.streamingaead.StreamingAeadConfig
import com.google.crypto.tink.streamingaead.StreamingAeadFactory
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Arrays

class VaultCryptoException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Tink StreamingAead (AES-256-GCM-HKDF, 4 KiB segments) used for every `.svblob` and backup stream.
 * AAD is the exact `aad_bytes` persisted in `sealed_dek_envelopes`; never empty for vault blobs.
 */
object VaultCrypto {
    init {
        ensureRegistered()
    }

    @Volatile
    private var registered = false

    @Synchronized
    fun ensureRegistered() {
        if (registered) return
        StreamingAeadConfig.register()
        HybridConfig.register()
        registered = true
    }

    const val STREAMING_KEY_TEMPLATE = "AES256_GCM_HKDF_4KB"
    const val ENVELOPE_KEY_TEMPLATE = "ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM"

    /** `keyEnvelopeAad(blobId) = SHA-256("SVAKA/v1/dek-envelope-aad" || blobIdUtf8)` per productmap 8.6F. */
    fun keyEnvelopeAad(blobId: String): ByteArray {
        require(blobId.isNotBlank()) { "blobId required" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update("SVAKA/v1/dek-envelope-aad".toByteArray(Charsets.UTF_8))
        md.update(blobId.toByteArray(Charsets.UTF_8))
        return md.digest()
    }

    /** File-stream AAD binding ciphertext to blob identity + version metadata. */
    fun blobAad(blobId: String, plainSizeBytes: Long, mimeType: String): ByteArray {
        require(blobId.isNotBlank()) { "blobId required" }
        require(plainSizeBytes >= 0) { "plainSizeBytes must be non-negative" }
        val out = ByteArrayOutputStream()
        out.write("SVAKA/v1/blob-aad".toByteArray(Charsets.UTF_8))
        out.write(0)
        out.write(blobId.toByteArray(Charsets.UTF_8))
        out.write(0)
        out.write(plainSizeBytes.toString().toByteArray(Charsets.UTF_8))
        out.write(0)
        out.write(mimeType.toByteArray(Charsets.UTF_8))
        return out.toByteArray()
    }

    fun generateStreamingKey(): KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get(STREAMING_KEY_TEMPLATE))

    fun generateEnvelopeKeyPair(): KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get(ENVELOPE_KEY_TEMPLATE))

    fun streamingPrimitive(handle: KeysetHandle): StreamingAead = StreamingAeadFactory.getPrimitive(handle)

    fun hybridEncrypt(publicHandle: KeysetHandle): HybridEncrypt = publicHandle.getPrimitive(HybridEncrypt::class.java)

    fun hybridDecrypt(privateHandle: KeysetHandle): HybridDecrypt = privateHandle.getPrimitive(HybridDecrypt::class.java)

    /** Encrypts [plaintext] with StreamingAead using [aad] and returns ciphertext bytes. */
    fun encrypt(handle: KeysetHandle, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        encryptStream(handle, plaintext.inputStream(), out, aad)
        return out.toByteArray()
    }

    /** Decrypts [ciphertext] with StreamingAead using [aad]. */
    fun decrypt(handle: KeysetHandle, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        decryptStream(handle, ciphertext.inputStream(), out, aad)
        return out.toByteArray()
    }

    fun encryptStream(handle: KeysetHandle, source: InputStream, sink: OutputStream, aad: ByteArray) {
        val primitive = streamingPrimitive(handle)
        try {
            primitive.newEncryptingStream(sink, aad).use { enc ->
                source.copyTo(enc)
            }
        } catch (e: Exception) {
            throw VaultCryptoException("vault stream encryption failed", e)
        }
    }

    fun decryptStream(handle: KeysetHandle, source: InputStream, sink: OutputStream, aad: ByteArray) {
        val primitive = streamingPrimitive(handle)
        try {
            primitive.newDecryptingStream(source, aad).use { dec ->
                dec.copyTo(sink)
            }
        } catch (e: Exception) {
            throw VaultCryptoException("vault stream decryption failed", e)
        }
    }

    /** Seals a raw 32-byte DEK for a blob recipient, returning HybridEncrypt ciphertext. */
    fun sealDek(recipientPublic: HybridEncrypt, blobId: String, dek: ByteArray): ByteArray {
        try {
            return recipientPublic.encrypt(dek, keyEnvelopeAad(blobId))
        } catch (e: Exception) {
            throw VaultCryptoException("DEK sealing failed", e)
        }
    }

    /** Opens a sealed DEK. Callers own and must zeroize the returned array after use. */
    fun openDek(recipientPrivate: HybridDecrypt, blobId: String, sealed: ByteArray): ByteArray {
        return try {
            recipientPrivate.decrypt(sealed, keyEnvelopeAad(blobId))
        } catch (e: Exception) {
            throw VaultCryptoException("DEK opening failed", e)
        }
    }

    /** Wraps private keyset bytes with Keystore-backed AES-GCM AAD via [wrap]. */
    fun wrapKeyset(aead: Aead, keysetBytes: ByteArray, aad: ByteArray): ByteArray {
        try {
            return aead.encrypt(keysetBytes, aad)
        } finally {
            Arrays.fill(keysetBytes, 0)
        }
    }
}

/** Memory hygiene helpers for data we own. JVM arrays cannot wipe Tink-internal copies. */
object SecretBytes {
    fun zeroize(vararg arrays: ByteArray?) {
        for (a in arrays) a?.fill(0)
    }

    fun zeroize(list: Collection<ByteArray>) {
        for (a in list) a.fill(0)
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)
}
