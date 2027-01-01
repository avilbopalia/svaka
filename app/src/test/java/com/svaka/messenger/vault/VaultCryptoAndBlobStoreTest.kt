package com.svaka.messenger.vault

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.vault.crypto.SecretBytes
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.crypto.VaultCryptoException
import com.svaka.messenger.vault.storage.BlobStoreException
import com.svaka.messenger.vault.storage.LocalBlobStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Arrays

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultCryptoAndBlobStoreTest {
    private lateinit var root: File
    private lateinit var db: SvakaDatabase
    private lateinit var store: LocalBlobStore
    private val now = 1_700_000_000_000L

    @Before
    fun setUp() {
        VaultCrypto.ensureRegistered()
        root = Files.createTempDirectory("svaka-blob-test").toFile()
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        store = LocalBlobStore(File(root, "blobs"), db, { now }, { /* Robolectric FileDescriptor.sync is a no-op shadow that throws */ })
    }

    @After
    fun tearDown() {
        db.close()
        root.deleteRecursively()
    }

    @Test
    fun streaming_aead_roundtrip_binds_aad_and_detects_tamper() {
        val key = VaultCrypto.generateStreamingKey()
        val aad = VaultCrypto.blobAad("00000000-0000-4000-8000-000000000001", 12_345, "application/pdf")
        val plain = ByteArray(20_000) { (it * 31 + 7).toByte() }
        val ct = VaultCrypto.encrypt(key, plain, aad)
        assertFalse(ct.contentEquals(plain))
        assertArrayEquals(plain, VaultCrypto.decrypt(key, ct, aad))
        // Tampered ciphertext fails authentication.
        val tampered = ct.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
        assertThrows(VaultCryptoException::class.java) { VaultCrypto.decrypt(key, tampered, aad) }
        // AAD from another blob fails.
        val otherAad = VaultCrypto.blobAad("00000000-0000-4000-8000-000000000002", 12_345, "application/pdf")
        assertThrows(VaultCryptoException::class.java) { VaultCrypto.decrypt(key, ct, otherAad) }
        // Wrong key fails.
        assertThrows(VaultCryptoException::class.java) { VaultCrypto.decrypt(VaultCrypto.generateStreamingKey(), ct, aad) }
        // Streaming across multiple 4 KiB segments.
        val big = ByteArray(100_000) { (it * 13).toByte() }
        val out = ByteArrayOutputStream()
        VaultCrypto.encryptStream(key, big.inputStream(), out, aad)
        val dec = ByteArrayOutputStream()
        VaultCrypto.decryptStream(key, out.toByteArray().inputStream(), dec, aad)
        assertArrayEquals(big, dec.toByteArray())
    }

    @Test
    fun sealed_dek_hybrid_envelope_roundtrip_and_aad_binding() {
        val privateHandle = VaultCrypto.generateEnvelopeKeyPair()
        val publicHandle = privateHandle.publicKeysetHandle
        val blobId = "11111111-1111-4111-8111-111111111111"
        val dek = ByteArray(32) { (it + 1).toByte() }
        val sealedA = VaultCrypto.sealDek(VaultCrypto.hybridEncrypt(publicHandle), blobId, dek)
        val sealedB = VaultCrypto.sealDek(VaultCrypto.hybridEncrypt(publicHandle), blobId, dek)
        // ECIES uses an ephemeral key per seal: outputs differ but both open to the same DEK.
        assertFalse(sealedA.contentEquals(sealedB))
        val opened = VaultCrypto.openDek(VaultCrypto.hybridDecrypt(privateHandle), blobId, sealedA)
        assertArrayEquals(dek, opened)
        assertThrows(VaultCryptoException::class.java) {
            VaultCrypto.openDek(VaultCrypto.hybridDecrypt(privateHandle), "22222222-2222-4222-8222-222222222222", sealedA)
        }
        SecretBytes.zeroize(dek, opened)
        assertTrue(dek.all { it == 0.toByte() })
        assertArrayEquals(
            MessageDigest.getInstance("SHA-256").digest("SVAKA/v1/dek-envelope-aad$blobId".toByteArray()),
            VaultCrypto.keyEnvelopeAad(blobId),
        )
    }

    @Test
    fun commit_encrypted_blob_then_stream_decrypt_with_zero_plaintext_temp_files() {
        val key = VaultCrypto.generateStreamingKey()
        val blobId = LocalBlobStore.newBlobId()
        val plain = ByteArray(70_000) { (it % 251).toByte() }
        val owner = ByteArray(16) { 9 }
        val blob = store.commitPlaintext(blobId, ByteArrayInputStream(plain), plain.size.toLong(), "text/plain", key, 1, owner, ByteArray(32) { 9 })
        assertEquals(now, blob.committedAtMs)
        assertTrue(blob.sizeBytes > plain.size)
        val file = File(store.committedDir, "$blobId.svblob")
        assertTrue(file.isFile)
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(file.readBytes()), blob.cipherSha256)

        // No plaintext artefacts: committed dir contains only the ciphertext file, partial dir is empty.
        assertEquals(listOf("$blobId.svblob"), store.committedDir.list()!!.toList())
        assertTrue(store.partialDir.list()!!.isEmpty())
        assertFalse(file.readBytes().containsSlice(plain.copyOfRange(0, 64)))

        // AAD row is required to open; write it and decrypt directly to sink (no temp file).
        val aad = com.svaka.messenger.vault.crypto.BlobAAD(blobId = blobId, creatorDeviceId = ByteArray(32) { 9 }).encode()
        db.vaultDao().upsertSealedDek(
            com.svaka.messenger.data.db.SealedDekEnvelopeEntity(blobId, byteArrayOf(1), aad, now),
        )
        val out = ByteArrayOutputStream()
        store.decryptTo(blobId, key, out)
        assertArrayEquals(plain, out.toByteArray())
        assertEquals(1, db.vaultDao().referenceCount(blobId))
        assertTrue(store.partialDir.list()!!.isEmpty())

        // Wrong declared plainSize is rejected and leaves no committed file or row.
        val otherId = LocalBlobStore.newBlobId()
        assertThrows(BlobStoreException::class.java) {
            store.commitPlaintext(otherId, ByteArrayInputStream(plain), 100, "text/plain", key, 1, owner, ByteArray(32) { 9 })
        }
        assertNull(db.vaultDao().blob(otherId))
        assertFalse(File(store.committedDir, "$otherId.svblob").exists())
    }

    @Test
    fun range_download_merges_intervals_and_promotes_only_after_hash_check() {
        val blobId = LocalBlobStore.newBlobId()
        val temp = LocalBlobStore.newTempName()
        // Arbitrary ciphertext payload (loader verifies only exact size + digest).
        val cipher = ByteArray(10_000) { ((it * 7) % 256).toByte() }
        val sha = MessageDigest.getInstance("SHA-256").digest(cipher)
        store.createPartial(blobId, sha, cipher.size.toLong(), temp)
        assertThrows(BlobStoreException::class.java) { store.writePartialRange(blobId, 0, ByteArray(20_000)) }
        // Out-of-order overlapping ranges merge into [0,4000) and [6000,10000).
        store.writePartialRange(blobId, 1000, cipher.copyOfRange(1000, 4000))
        store.writePartialRange(blobId, 0, cipher.copyOfRange(0, 1500))
        store.writePartialRange(blobId, 6000, cipher.copyOfRange(6000, 10000))
        assertEquals(2, db.vaultDao().partialIntervals(blobId).size)
        assertThrows(BlobStoreException::class.java) { store.completePartial(blobId) }
        store.writePartialRange(blobId, 3000, cipher.copyOfRange(3000, 6500))
        val intervals = db.vaultDao().partialIntervals(blobId)
        assertEquals(1, intervals.size)
        assertEquals(0L, intervals[0].startOffset)
        assertEquals(10_000L, intervals[0].endOffsetExclusive)
        val committed = store.completePartial(blobId)
        assertArrayEquals(sha, committed.cipherSha256)
        assertEquals(10_000L, committed.sizeBytes)
        assertNull(db.vaultDao().partialBlob(blobId))
        assertTrue(File(store.committedDir, "$blobId.svblob").isFile)
        assertTrue(store.partialDir.list()!!.isEmpty())
    }

    @Test
    fun corrupted_partial_is_reset_and_gc_removes_unreferenced_blobs_and_dek() {
        val key = VaultCrypto.generateStreamingKey()
        val blobId = LocalBlobStore.newBlobId()
        val good = ByteArray(4096) { 1 }
        store.commitPlaintext(blobId, ByteArrayInputStream(good), good.size.toLong(), "x/y", key, 1, ByteArray(16) { 1 }, ByteArray(32) { 1 })
        val sealed = com.svaka.messenger.data.db.SealedDekEnvelopeEntity(blobId, byteArrayOf(1), byteArrayOf(2), now)
        db.vaultDao().upsertSealedDek(sealed)

        val partialId = LocalBlobStore.newBlobId()
        val temp = LocalBlobStore.newTempName()
        val goodCipher = ByteArray(100) { 5 }
        val expectedSha = MessageDigest.getInstance("SHA-256").digest(goodCipher)
        store.createPartial(partialId, expectedSha, 100, temp)
        store.writePartialRange(partialId, 0, ByteArray(100) { 6 })
        assertThrows(BlobStoreException::class.java) { store.completePartial(partialId) }
        // Reset cleared coverage and bytes but kept the transfer intent resolvable.
        assertEquals(0, db.vaultDao().partialIntervals(partialId).size)
        assertEquals(0L, File(store.partialDir, "$temp.part").length())
        assertNull(db.vaultDao().blob(partialId))

        // A live reference protects the blob from GC.
        assertTrue(store.gcUnreferencedBlobs(now + 1).isEmpty())
        assertEquals(1, db.vaultDao().deleteAllBlobReferencesForOwner(1, ByteArray(16) { 1 }))
        // GC before grace window does nothing; after grace removes blob row, DEK row, and ciphertext.
        assertTrue(store.gcUnreferencedBlobs(now).isEmpty())
        assertEquals(listOf(blobId), store.gcUnreferencedBlobs(now + 1))
        assertNull(db.vaultDao().blob(blobId))
        assertNull(db.vaultDao().sealedDek(blobId))
        assertFalse(File(store.committedDir, "$blobId.svblob").exists())

        val removedPartial = store.gcStalePartials(now + 1)
        assertEquals(listOf(partialId), removedPartial)
        assertFalse(File(store.partialDir, "$temp.part").exists())
        assertTrue(store.partialDir.list()!!.isEmpty())
    }

    @Test
    fun blob_id_path_traversal_is_rejected() {
        val key = VaultCrypto.generateStreamingKey()
        for (bad in listOf("../escape", "ABCDEF00-0000-4000-8000-000000000000", "x/y", "")) {
            assertThrows(IllegalArgumentException::class.java) {
                store.commitPlaintext(bad, ByteArrayInputStream(byteArrayOf(1)), 1, "x/y", key, 1, ByteArray(16), ByteArray(32) { 1 })
            }
        }
        val out = store.committedDir.parentFile!!.listFiles()!!.map { it.name }.toSet()
        assertFalse(out.contains("escape"))
        val bytes = ByteArray(32) { 3 }
        assertArrayEquals(bytes.copyOf(), Arrays.copyOf(bytes, 32))
    }
}

private fun ByteArray.containsSlice(slice: ByteArray): Boolean {
    if (slice.isEmpty()) return true
    outer@ for (i in 0..(size - slice.size)) {
        for (j in slice.indices) if (this[i + j] != slice[j]) continue@outer
        return true
    }
    return false
}
