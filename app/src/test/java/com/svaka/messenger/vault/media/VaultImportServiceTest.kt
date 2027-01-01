package com.svaka.messenger.vault.media

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.vault.crypto.SealedDekIntake
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.storage.LocalBlobStore
import org.junit.After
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
import java.security.MessageDigest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultImportServiceTest {
    private lateinit var root: File
    private lateinit var db: SvakaDatabase
    private lateinit var store: LocalBlobStore
    private lateinit var envelopePrivate: com.google.crypto.tink.KeysetHandle
    private lateinit var vaultImport: VaultImportService
    private val localDeviceId = ByteArray(32) { 0x2b }
    private val ownerMemberId = ByteArray(16) { 7 }

    @Before
    fun setUp() {
        root = Files.createTempDirectory("vault-import").toFile()
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        store = LocalBlobStore(root, db, clock = { 88_000L }, syncFile = {})
        envelopePrivate = VaultCrypto.generateEnvelopeKeyPair()
        val attachmentImport = AttachmentImportService(
            store = store,
            database = db,
            localDeviceId = localDeviceId,
            localPublicEncryptProvider = { VaultCrypto.hybridEncrypt(envelopePrivate.publicKeysetHandle) },
            clock = { 88_000L },
        )
        vaultImport = VaultImportService(
            importService = attachmentImport,
            database = db,
            writerDeviceId = localDeviceId,
            clock = { 88_000L },
        )
    }

    @After
    fun tearDown() {
        db.close()
        root.deleteRecursively()
    }

    @Test
    fun import_stream_creates_manifest_row_blob_and_sealed_dek_and_decrypts() {
        val plain = "family secret document".toByteArray(Charsets.UTF_8)
        val result = vaultImport.importStream(
            source = ByteArrayInputStream(plain),
            plainSizeBytes = plain.size.toLong(),
            mimeType = "text/plain",
            filename = "secret.txt",
            scopeType = VaultImportService.SCOPE_PERSONAL,
            scopeOwnerMemberId = ownerMemberId,
            folderPath = "/docs",
        )

        val manifest = db.vaultDao().manifest(result.fileVersionId)
        assertNotNull(manifest)
        manifest!!
        assertEquals("secret.txt", manifest.filename)
        assertEquals("/docs", manifest.folderPath)
        assertEquals(VaultImportService.SCOPE_PERSONAL, manifest.scopeType)
        assertTrue(ownerMemberId.contentEquals(manifest.scopeOwnerMemberId))
        assertEquals(result.blobId, manifest.blobId)
        assertTrue(MessageDigest.getInstance("SHA-256").digest(manifest.manifestCbor).contentEquals(manifest.manifestHash))
        assertTrue(File(store.committedDir, "${result.blobId}.svblob").isFile)
        assertNotNull(db.vaultDao().sealedDek(result.blobId))
        assertEquals(1, db.vaultDao().blobReferences(result.blobId).size)
        assertEquals(
            SealedDekIntake.OWNER_VAULT_MANIFEST,
            db.vaultDao().blobReferences(result.blobId).first().ownerKind,
        )
        assertTrue(
            db.vaultDao().activeManifests(VaultImportService.SCOPE_PERSONAL, ownerMemberId)
                .any { it.fileVersionId.contentEquals(result.fileVersionId) },
        )

        // Stored blob decrypts back to the exact plaintext (no plaintext file was written).
        val sealed = db.vaultDao().sealedDek(result.blobId)!!
        val dek = VaultCrypto.openDek(VaultCrypto.hybridDecrypt(envelopePrivate), result.blobId, sealed.sealedDek)
        try {
            val key = AttachmentImportService.reconstructStreamingKey(dek)
            val out = ByteArrayOutputStream()
            store.decryptTo(result.blobId, key, out)
            assertTrue(plain.contentEquals(out.toByteArray()))
        } finally {
            dek.fill(0)
        }
    }

    @Test
    fun personal_scope_without_owner_is_rejected() {
        val plain = byteArrayOf(1, 2, 3)
        runCatching {
            vaultImport.importStream(
                source = ByteArrayInputStream(plain),
                plainSizeBytes = plain.size.toLong(),
                mimeType = "application/octet-stream",
                filename = "x.bin",
                scopeType = VaultImportService.SCOPE_PERSONAL,
                scopeOwnerMemberId = null,
                folderPath = "/",
            )
        }.also { assertTrue(it.isFailure) }
    }
}
