package com.svaka.messenger.vault

import com.svaka.messenger.vault.crypto.UnlockedVaultSession
import com.svaka.messenger.vault.crypto.VaultCrypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class UnlockedVaultSessionTest {
    private fun fixture(): Triple<UnlockedVaultSession, List<Pair<String, ByteArray>>, ByteArray> {
        VaultCrypto.ensureRegistered()
        val priv = VaultCrypto.generateEnvelopeKeyPair()
        val pub = priv.publicKeysetHandle
        val enc = VaultCrypto.hybridEncrypt(pub)
        val items = (0 until 3).map { i ->
            val blobId = "00000000-0000-4000-8000-00000000000$i"
            val dek = ByteArray(32) { (i * 17 + it + 1).toByte() }
            blobId to VaultCrypto.sealDek(enc, blobId, dek)
        }
        return Triple(UnlockedVaultSession(VaultCrypto.hybridDecrypt(priv)), items, items[0].second)
    }

    @Test
    fun wrapped_deks_are_cached_under_ram_session_key_and_open_correctly() {
        val (session, items, _) = fixture()
        val raw0 = session.unwrapDek(items[0].first, items[0].second)
        assertEquals(32, raw0.size)
        assertArrayEquals(ByteArray(32) { (it + 1).toByte() }, raw0)
        assertTrue(session.isCached(items[0].first))
        val again = session.cachedDek(items[0].first)!!
        assertArrayEquals(raw0, again)
        assertTrue(raw0.contentEquals(again))
        raw0.fill(0)
        again.fill(0)
        // Wrong blob id binding rejects sealed envelope.
        assertThrows(RuntimeException::class.java) { session.unwrapDek(items[1].first, items[0].second) }
        assertFalse(session.isCached(items[1].first))
        session.close()
    }

    @Test
    fun cache_is_bounded_lru_and_eviction_requires_unwrap_again() {
        VaultCrypto.ensureRegistered()
        val priv = VaultCrypto.generateEnvelopeKeyPair()
        val enc = VaultCrypto.hybridEncrypt(priv.publicKeysetHandle)
        val small = UnlockedVaultSession(VaultCrypto.hybridDecrypt(priv), maxCacheEntries = 2)
        val ids = (0 until 3).map { "10000000-0000-4000-8000-00000000000$it" }
        val sealed = ids.map { id -> id to VaultCrypto.sealDek(enc, id, ByteArray(32) { (id.last().code + it).toByte() }) }
        small.unwrapDek(sealed[0].first, sealed[0].second).fill(0)
        small.unwrapDek(sealed[1].first, sealed[1].second).fill(0)
        assertEquals(2, small.cacheSize())
        small.cachedDek(sealed[0].first)!!.fill(0) // touch 0 -> least recently used becomes 1
        small.unwrapDek(sealed[2].first, sealed[2].second).fill(0) // evicts 1
        assertEquals(2, small.cacheSize())
        assertTrue(small.isCached(sealed[0].first))
        assertFalse(small.isCached(sealed[1].first))
        assertTrue(small.isCached(sealed[2].first))
        small.evict(sealed[2].first)
        assertFalse(small.isCached(sealed[2].first))
        small.close()
    }

    @Test
    fun close_wipes_session_key_clears_cache_and_blocks_all_operations() {
        val (session, items, _) = fixture()
        session.unwrapDek(items[0].first, items[0].second).fill(0)
        val keyRef = session.sessionKeyBytesForTest()!!
        assertTrue(keyRef.any { it.toInt() != 0 })
        session.close()
        assertTrue(keyRef.all { it == 0.toByte() })
        assertNull(session.sessionKeyBytesForTest())
        assertEquals(0, session.cacheSize())
        assertFalse(session.isCached(items[0].first))
        assertNull(session.cachedDek(items[0].first))
        assertThrows(IllegalStateException::class.java) { session.unwrapDek(items[0].first, items[0].second) }
        // Double close is idempotent.
        session.close()
    }

    @Test
    fun evict_removes_single_entry_without_closing_session() {
        val (session, items, _) = fixture()
        session.unwrapDek(items[0].first, items[0].second).fill(0)
        session.unwrapDek(items[1].first, items[1].second).fill(0)
        session.evict(items[0].first)
        assertFalse(session.isCached(items[0].first))
        assertTrue(session.isCached(items[1].first))
        session.close()
    }
}
