package com.svaka.messenger.backup

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.security.kdf.Argon2Params
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.media.AttachmentImportService
import com.svaka.messenger.vault.media.VaultImportService
import com.svaka.messenger.vault.storage.LocalBlobStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.MessageDigest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BackupServiceTest {
    private lateinit var root: File
    private lateinit var db: SvakaDatabase
    private lateinit var store: LocalBlobStore
    private lateinit var envelopePrivate: com.google.crypto.tink.KeysetHandle
    private lateinit var service: BackupService
    private val localDeviceId = ByteArray(32) { 0x2b }
    private val ownerMemberId = ByteArray(16) { 7 }
    private val transport = Ed25519Transport.generate()
    private val passphrase = "correct horse battery staple".toByteArray(Charsets.UTF_8)

    private fun fakeKdf(password: ByteArray, salt: ByteArray, params: Argon2Params, outLen: Int): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        md.update(password)
        md.update(salt)
        md.update(ByteBuffer.allocate(12).putInt(params.memoryKiB).putInt(params.iterations).putInt(params.parallelism).array())
        val base = md.digest()
        return ByteArray(outLen) { base[it % base.size] }
    }

    @Before
    fun setUp() {
        root = Files.createTempDirectory("backup-service").toFile()
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        store = LocalBlobStore(root, db, clock = { 99_000L }, syncFile = {})
        envelopePrivate = VaultCrypto.generateEnvelopeKeyPair()
        service = BackupService(
            database = db,
            blobStore = store,
            container = BackupContainer(kdf = ::fakeKdf),
            clock = { 99_000L },
        )
        val vaultImport = VaultImportService(
            importService = AttachmentImportService(
                store = store,
                database = db,
                localDeviceId = localDeviceId,
                localPublicEncryptProvider = { VaultCrypto.hybridEncrypt(envelopePrivate.publicKeysetHandle) },
                clock = { 99_000L },
            ),
            database = db,
            writerDeviceId = localDeviceId,
            clock = { 99_000L },
        )
        val plain = "backup me please".toByteArray(Charsets.UTF_8)
        vaultImport.importStream(
            source = ByteArrayInputStream(plain),
            plainSizeBytes = plain.size.toLong(),
            mimeType = "text/plain",
            filename = "note.txt",
            scopeType = VaultImportService.SCOPE_PERSONAL,
            scopeOwnerMemberId = ownerMemberId,
            folderPath = "/",
        )
    }

    @After
    fun tearDown() {
        db.close()
        root.deleteRecursively()
    }

    private fun serializeKeyset(handle: com.google.crypto.tink.KeysetHandle): ByteArray {
        val baos = ByteArrayOutputStream()
        com.google.crypto.tink.CleartextKeysetHandle.write(
            handle,
            com.google.crypto.tink.BinaryKeysetWriter.withOutputStream(baos),
        )
        return baos.toByteArray()
    }

    @Test
    fun backup_then_restore_into_fresh_db_recovers_manifest_blob_and_settings() {
        val out = ByteArrayOutputStream()
        val result = service.writeBackup(
            sink = out,
            passphrase = passphrase,
            settings = mapOf("mode" to "STANDARD", "state" to "VAULT_LOCKED"),
            rosterMarker = ByteArray(32) { 3 },
            transportSign = { Ed25519Transport.sign(transport.privateSeed, it) },
            envelopeKeysetBytes = serializeKeyset(envelopePrivate),
        )
        assertTrue(result.bytesWritten > 0)
        assertTrue(result.recordCount >= 4)

        // Fresh "device": empty DB + empty blob root.
        val restoreRoot = Files.createTempDirectory("backup-restore").toFile()
        val restoreDb = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        val restoreStore = LocalBlobStore(restoreRoot, restoreDb, clock = { 1L }, syncFile = {})
        val restoreService = BackupService(
            database = restoreDb,
            blobStore = restoreStore,
            container = BackupContainer(kdf = ::fakeKdf),
            clock = { 1L },
        )
        var appliedSettings: Map<String, String>? = null
        // Restoring device has a NEW envelope keypair: DEKs must be re-sealed to it.
        val newEnvelopePrivate = VaultCrypto.generateEnvelopeKeyPair()
        val report = restoreService.restoreBackup(
            source = ByteArrayInputStream(out.toByteArray()),
            passphrase = passphrase,
            expectedTransportPub = transport.publicKey,
            applySettings = { appliedSettings = it },
            restoreEnvelopePublic = { VaultCrypto.hybridEncrypt(newEnvelopePrivate.publicKeysetHandle) },
        )
        assertEquals(result.recordCount, report.recordCount)
        assertTrue(report.headerSignerKnown)
        assertEquals(mapOf("mode" to "STANDARD", "state" to "VAULT_LOCKED"), appliedSettings)

        val manifests = restoreDb.vaultDao().allManifests()
        assertEquals(1, manifests.size)
        val manifest = manifests.first()
        assertEquals("note.txt", manifest.filename)
        assertTrue(ownerMemberId.contentEquals(manifest.scopeOwnerMemberId))
        val blobId = manifest.blobId
        assertNotNull(restoreDb.vaultDao().blob(blobId))
        assertNotNull(restoreDb.vaultDao().sealedDek(blobId))
        assertTrue(File(restoreStore.committedDir, "$blobId.svblob").isFile)

        // Restored blob decrypts with the NEW device envelope key (re-sealed on restore);
        // the old envelope private key must no longer open the DEK.
        val sealed = restoreDb.vaultDao().sealedDek(blobId)!!
        val oldOpen = runCatching {
            VaultCrypto.openDek(VaultCrypto.hybridDecrypt(envelopePrivate), blobId, sealed.sealedDek)
        }
        assertTrue("old envelope key must not open re-sealed DEK", oldOpen.isFailure)
        val dek = VaultCrypto.openDek(VaultCrypto.hybridDecrypt(newEnvelopePrivate), blobId, sealed.sealedDek)
        try {
            val key = AttachmentImportService.reconstructStreamingKey(dek)
            val plainOut = ByteArrayOutputStream()
            restoreStore.decryptTo(blobId, key, plainOut)
            assertEquals("backup me please", plainOut.toString(Charsets.UTF_8))
        } finally {
            dek.fill(0)
        }
        restoreDb.close()
        restoreRoot.deleteRecursively()
    }

    @Test
    fun wrong_passphrase_restore_fails_and_leaves_db_unchanged() {
        val out = ByteArrayOutputStream()
        service.writeBackup(
            sink = out,
            passphrase = passphrase,
            settings = emptyMap(),
            rosterMarker = null,
            transportSign = { Ed25519Transport.sign(transport.privateSeed, it) },
        )
        val before = db.vaultDao().allManifests().size
        try {
            service.restoreBackup(
                source = ByteArrayInputStream(out.toByteArray()),
                passphrase = "wrong wrong wrong passphrase".toByteArray(Charsets.UTF_8),
                expectedTransportPub = transport.publicKey,
            )
            fail("wrong passphrase must fail authentication")
        } catch (e: Exception) {
            // expected: BackupException from AEAD authentication
        }
        assertEquals(before, db.vaultDao().allManifests().size)
    }
}
