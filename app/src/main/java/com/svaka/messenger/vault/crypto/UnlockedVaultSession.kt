package com.svaka.messenger.vault.crypto

import com.google.crypto.tink.HybridDecrypt
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * RAM-only unlocked vault state (productmap 8.6 Algorithm F).
 *
 * Holds the Tink HybridDecrypt reference and an in-RAM random 256-bit AES-GCM session key. Cached
 * DEKs are stored only as AES-GCM ciphertext under the session key, never as raw DEKs. `close()`
 * zeroes the session key and clears entries before dropping the primitive; any ciphertext map
 * lingering in garbage-collected memory is then useless.
 */
class UnlockedVaultSession(
    private val hybridDecrypt: HybridDecrypt,
    private val maxCacheEntries: Int = 64,
    private val random: SecureRandom = SecureRandom(),
) : AutoCloseable {
    private val lock = Any()
    private var sessionKey: ByteArray? = ByteArray(32).also { random.nextBytes(it) }
    private var closed = false
    private val cache = object : LinkedHashMap<String, CachedDek>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedDek>?): Boolean = size > maxCacheEntries
    }

    private class CachedDek(val iv: ByteArray, val ciphertext: ByteArray)

    /** Opens a sealed DEK and caches it wrapped under the RAM session key. Caller must zeroize result. */
    fun unwrapDek(blobId: String, sealedDek: ByteArray): ByteArray = synchronized(lock) {
        check(!closed) { "vault session is locked" }
        val raw = VaultCrypto.openDek(hybridDecrypt, blobId, sealedDek)
        try {
            val copy = raw.copyOf()
            try {
                val key = sessionKey ?: throw IllegalStateException("vault session is locked")
                val iv = ByteArray(GCM_IV_BYTES).also { random.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
                cache[blobId] = CachedDek(iv, cipher.doFinal(copy))
            } finally {
                copy.fill(0)
            }
            raw
        } catch (e: Exception) {
            raw.fill(0)
            throw e
        }
    }

    /** True when a wrapped DEK for [blobId] is in the LRU (still requires session key to use). */
    fun isCached(blobId: String): Boolean = synchronized(lock) { !closed && cache.containsKey(blobId) }

    fun cacheSize(): Int = synchronized(lock) { if (closed) 0 else cache.size }

    /** Removes one cached wrapped DEK (called when a viewer closes). */
    fun evict(blobId: String) {
        synchronized(lock) { cache.remove(blobId) }
    }

    /** Returns a fresh raw DEK copy from the cache for one short-lived stream; caller must zeroize. */
    fun cachedDek(blobId: String): ByteArray? = synchronized(lock) {
        if (closed) return null
        val entry = cache[blobId] ?: return null
        val key = sessionKey ?: throw IllegalStateException("vault session is locked")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, entry.iv))
        cipher.doFinal(entry.ciphertext)
    }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            sessionKey?.fill(0)
            sessionKey = null
            cache.clear()
        }
    }

    /** Test/diagnostic: verifies the session key buffer was zeroized when this instance created it. */
    internal fun sessionKeyBytesForTest(): ByteArray? = synchronized(lock) { sessionKey }

    companion object {
        private const val GCM_IV_BYTES = 12
    }
}
