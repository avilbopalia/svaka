package com.svaka.messenger.vault.media

import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Encrypted thumbnail cache (FF-11, NFR-SEC-10): thumbnails never touch disk in plaintext.
 *
 * - Cache entries are AES-256-GCM ciphertext under a RAM-only key (never persisted).
 * - The key derivation input includes the scope (`personal:<memberHex>` / `family`) plus the
 *   blob id, so a thumbnail cannot be replayed across scopes.
 * - [clear] zeroes the key and deletes every ciphertext file; called from the lock path
 *   (`LockSideEffects.wipeRamKeysAndCloseViewers`) and on Panic Lock. After a lock the old
 *   ciphertexts are undecryptable even if a filesystem copy survived.
 */
class EncryptedThumbnailCache(
    private val cacheRoot: File,
    private val random: SecureRandom = SecureRandom(),
) : AutoCloseable {
    private val lock = Any()
    private var key: ByteArray? = null
    private val dir: File get() = File(cacheRoot, "thumbs").apply { mkdirs() }

    private fun fileFor(scope: String, blobId: String): File {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("SVAKA/v1/thumbnail-key\u0000".toByteArray(Charsets.US_ASCII))
        md.update(scope.toByteArray(Charsets.UTF_8))
        md.update(0)
        md.update(blobId.toByteArray(Charsets.UTF_8))
        val id = md.digest()
        val name = id.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return File(dir, "$name.enc")
    }

    private fun ensureKeyLocked(): ByteArray {
        key?.let { return it }
        return ByteArray(32).also { random.nextBytes(it) }.also { key = it }
    }

    /** Stores an encrypted thumbnail; returns false when inputs are out of bounds. */
    fun put(scope: String, blobId: String, jpegBytes: ByteArray): Boolean {
        if (scope.isBlank() || blobId.isBlank() || jpegBytes.isEmpty() || jpegBytes.size > MAX_THUMB_BYTES) return false
        synchronized(lock) {
            return runCatching {
                val k = key ?: return false
                val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(128, iv))
                cipher.updateAAD(aad(scope, blobId))
                val ct = cipher.doFinal(jpegBytes)
                val tmp = File(dir, ".thumb.tmp")
                tmp.writeBytes(iv + ct)
                val target = fileFor(scope, blobId)
                if (!tmp.renameTo(target)) {
                    tmp.delete()
                    target.writeBytes(iv + ct)
                    tmp.delete()
                }
                true
            }.getOrDefault(false)
        }
    }

    /** Returns decrypted thumbnail bytes for (scope, blobId), or null if absent/locked/corrupt. */
    fun get(scope: String, blobId: String): ByteArray? {
        synchronized(lock) {
            val k = key ?: return null
            val file = fileFor(scope, blobId)
            if (!file.isFile) return null
            return runCatching {
                val raw = file.readBytes()
                if (raw.size <= IV_BYTES) return null
                val iv = raw.copyOfRange(0, IV_BYTES)
                val ct = raw.copyOfRange(IV_BYTES, raw.size)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(128, iv))
                cipher.updateAAD(aad(scope, blobId))
                cipher.doFinal(ct)
            }.getOrNull()
        }
    }

    /** Zeroizes the RAM key and deletes all ciphertext files (lock / Panic Lock path). */
    fun clear() {
        synchronized(lock) {
            key?.fill(0)
            key = null
            runCatching {
                File(cacheRoot, "thumbs").listFiles()?.forEach { it.delete() }
            }
        }
    }

    override fun close() = clear()

    private fun aad(scope: String, blobId: String): ByteArray =
        "SVAKA/v1/thumbnail-aad\u0000".toByteArray(Charsets.US_ASCII) +
            scope.toByteArray(Charsets.UTF_8) + byteArrayOf(0) + blobId.toByteArray(Charsets.UTF_8)

    companion object {
        const val MAX_THUMB_BYTES = 256 * 1024
        private const val IV_BYTES = 12
    }
}
