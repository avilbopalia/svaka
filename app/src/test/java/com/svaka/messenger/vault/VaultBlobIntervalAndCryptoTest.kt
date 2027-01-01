package com.svaka.messenger.vault

import com.google.crypto.tink.BinaryKeysetWriter
import com.google.crypto.tink.CleartextKeysetHandle
import com.svaka.messenger.vault.crypto.SecretBytes
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.crypto.VaultCryptoException
import com.svaka.messenger.vault.storage.BlobIntervalSet
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class VaultBlobIntervalAndCryptoTest {
    @Test
    fun blobIntervalSetNormalizesMergesAndChecksCompleteness() {
        val raw = listOf(10L to 20L, 0L to 5L, 5L to 10L, 25L to 25L, 22L to 30L, 19L to 23L)
        val norm = BlobIntervalSet.normalize(raw)
        assertEquals(listOf(0L to 30L), norm)
        assertTrue(BlobIntervalSet.isCanonical(norm))
        assertTrue(BlobIntervalSet.isComplete(norm, 30L))
        assertFalse(BlobIntervalSet.isComplete(norm, 31L))

        val disjoint = BlobIntervalSet.merge(listOf(0L to 10L), listOf(12L to 20L))
        assertEquals(listOf(0L to 10L, 12L to 20L), disjoint)
        assertTrue(BlobIntervalSet.isCanonical(disjoint))
        assertFalse(BlobIntervalSet.isComplete(disjoint, 20L))
        assertFalse(BlobIntervalSet.isCanonical(listOf(0L to 5L, 5L to 10L)))

        assertThrows(IllegalArgumentException::class.java) {
            BlobIntervalSet.normalize(listOf(10L to 5L))
        }
    }

    @Test
    fun vaultCryptoStreamingAndHybridEnvelopeBindAadAndZeroizeSecrets() {
        val streamKey = VaultCrypto.generateStreamingKey()
        val blobId = "blob-123"
        val aad = VaultCrypto.blobAad(blobId, 11L, "text/plain")
        val pt = "hello vault".toByteArray(Charsets.UTF_8)
        val ct = VaultCrypto.encrypt(streamKey, pt, aad)
        assertArrayEquals(pt, VaultCrypto.decrypt(streamKey, ct, aad))

        assertThrows(VaultCryptoException::class.java) {
            VaultCrypto.decrypt(streamKey, ct, VaultCrypto.blobAad("other-blob", 11L, "text/plain"))
        }

        val envKp = VaultCrypto.generateEnvelopeKeyPair()
        val rawDek = ByteArray(32) { (it + 7).toByte() }
        val sealed = VaultCrypto.sealDek(VaultCrypto.hybridEncrypt(envKp.publicKeysetHandle), blobId, rawDek)
        val opened = VaultCrypto.openDek(VaultCrypto.hybridDecrypt(envKp), blobId, sealed)
        assertArrayEquals(rawDek, opened)

        assertThrows(VaultCryptoException::class.java) {
            VaultCrypto.openDek(VaultCrypto.hybridDecrypt(envKp), "wrong-blob", sealed)
        }

        SecretBytes.zeroize(rawDek, opened)
        assertTrue(rawDek.all { it == 0.toByte() })
        assertTrue(opened.all { it == 0.toByte() })

        val serialized = ByteArrayOutputStream().also {
            @Suppress("DEPRECATION")
            CleartextKeysetHandle.write(streamKey, BinaryKeysetWriter.withOutputStream(it))
        }.toByteArray()
        val aead = streamKey.let {
            VaultCrypto.generateEnvelopeKeyPair().publicKeysetHandle // ensure Tink registered
            object : com.google.crypto.tink.Aead {
                override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray = plaintext.copyOf()

                override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray = ciphertext.copyOf()
            }
        }
        VaultCrypto.wrapKeyset(aead, serialized, aad)
        assertTrue(serialized.all { it == 0.toByte() })
    }
}
