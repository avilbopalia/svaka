package com.svaka.messenger.vault.media

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.messaging.FileMetaPayload
import com.svaka.messenger.messaging.VoiceNoteMetaPayload
import com.svaka.messenger.vault.crypto.BlobAAD
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.storage.LocalBlobStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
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

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AttachmentImportServiceTest {
    private lateinit var root: File
    private lateinit var service: AttachmentImportService
    private lateinit var envelopePrivate: com.google.crypto.tink.KeysetHandle
    private lateinit var store: LocalBlobStore
    private val localDeviceId = ByteArray(32) { 0x2b }

    @Before
    fun setUp() {
        root = Files.createTempDirectory("attachment-import").toFile()
        val db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        testDb = db
        store = LocalBlobStore(root, db, clock = { 77_000L }, syncFile = {})
        envelopePrivate = VaultCrypto.generateEnvelopeKeyPair()
        service = AttachmentImportService(
            store = store,
            database = db,
            localDeviceId = localDeviceId,
            localPublicEncryptProvider = { VaultCrypto.hybridEncrypt(envelopePrivate.publicKeysetHandle) },
            clock = { 77_000L },
        )
    }

    private var testDb: com.svaka.messenger.data.db.SvakaDatabase? = null

    @After
    fun tearDown() {
        testDb?.close()
        root.deleteRecursively()
    }

    @Test
    fun import_stream_seals_dek_with_canonical_aad_and_decrypts_exact_plaintext() {
        val plain = ByteArray(50_000) { (it % 251).toByte() }
        val imported = service.importStream(
            source = ByteArrayInputStream(plain),
            plainSizeBytes = plain.size.toLong(),
            mimeType = "text/plain",
            filename = "note.txt",
            ownerId = ByteArray(16) { 4 },
        )
        assertTrue(File(store.committedDir, "${imported.blobId}.svblob").isFile)
        assertEquals(plain.size.toLong(), imported.plainSizeBytes)
        assertTrue(imported.cipherSizeBytes > plain.size)

        val sealedRow = testDb!!.vaultDao().sealedDek(imported.blobId)!!
        assertArrayEquals(BlobAAD(blobId = imported.blobId, creatorDeviceId = localDeviceId).encode(), sealedRow.aadBytes)
        val openedDek = VaultCrypto.openDek(
            VaultCrypto.hybridDecrypt(envelopePrivate), imported.blobId, sealedRow.sealedDek,
        )
        assertArrayEquals(imported.dekBytes, openedDek)
        openedDek.fill(0)

        val reconstructed = AttachmentImportService.reconstructStreamingKey(imported.dekBytes.copyOf())
        val out = ByteArrayOutputStream()
        store.decryptTo(imported.blobId, reconstructed, out)
        assertArrayEquals(plain, out.toByteArray())

        val meta = FileMetaPayload.decode(
            FileMetaPayload(
                imported.blobId, "note.txt", "text/plain", imported.plainSizeBytes,
                imported.cipherSizeBytes, imported.cipherSha256,
            ).encode(),
        )
        assertEquals(imported.blobId, meta.blobId)
        assertArrayEquals(imported.cipherSha256, meta.cipherSha256)
        imported.wipeDek()
        assertTrue(imported.dekBytes.all { it == 0.toByte() })
    }

    @Test
    fun voice_note_meta_payload_roundtrip_and_bounds() {
        val meta = VoiceNoteMetaPayload(
            blobId = "123e4567-e89b-12d3-a456-426614174000",
            durationMs = 12_500,
            mimeType = VoiceNoteMetaPayload.VOICE_MIME_TYPE,
            plainSizeBytes = 40_000,
            cipherSizeBytes = 41_000,
            cipherSha256 = ByteArray(32) { 3 },
            sampleRateHz = VoiceNoteMetaPayload.SAMPLE_RATE_HZ,
            channels = VoiceNoteMetaPayload.CHANNELS_MONO,
        )
        val decoded = VoiceNoteMetaPayload.decode(meta.encode())
        assertEquals(12_500L, decoded.durationMs)
        assertEquals("audio/mp4", decoded.mimeType)
        assertNotNull(decoded)
    }
}
