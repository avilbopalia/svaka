package com.svaka.messenger.security.keystore

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyStore
import javax.crypto.spec.SecretKeySpec

class KeystoreWrappedBytesStoreTest {
    @Test
    fun save_load_roundtrip_never_stores_plaintext_and_wrong_key_fails() {
        val dir = Files.createTempDirectory("wrapped-bytes-test").toFile()
        try {
            val goodSecret = SecretKeySpec(ByteArray(32) { (it + 9).toByte() }, "AES")
            val ks = KeyStore.getInstance("JCEKS").apply { load(null) }
            val store = KeystoreWrappedBytesStore(dir, "transport_seed.wrapped", "svaka.test.wrap", ks) { goodSecret }
            assertNull(store.load())
            val seed = ByteArray(32) { (it * 3 + 1).toByte() }
            store.save(seed)
            assertTrue(store.exists())
            val fileBytes = File(dir, "transport_seed.wrapped").readBytes()
            assertFalse(fileBytes.containsSubarray(seed))
            assertArrayEquals(seed, store.load())

            val wrongSecret = SecretKeySpec(ByteArray(32) { 0x66.toByte() }, "AES")
            val wrongStore = KeystoreWrappedBytesStore(dir, "transport_seed.wrapped", "svaka.test.wrap", ks) { wrongSecret }
            try {
                wrongStore.load()
                fail("wrong wrap key decrypted transport seed")
            } catch (_: Exception) {
            }

            store.delete()
            assertFalse(store.exists())
            assertNull(store.load())
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun ByteArray.containsSubarray(needle: ByteArray): Boolean {
        if (needle.isEmpty() || size < needle.size) return false
        for (i in 0..(size - needle.size)) {
            var ok = true
            for (j in needle.indices) {
                if (this[i + j] != needle[j]) {
                    ok = false
                    break
                }
            }
            if (ok) return true
        }
        return false
    }
}
