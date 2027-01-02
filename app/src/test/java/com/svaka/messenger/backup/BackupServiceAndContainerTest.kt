package com.svaka.messenger.backup

import com.google.crypto.tink.BinaryKeysetWriter
import com.google.crypto.tink.CleartextKeysetHandle
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.data.db.BlobEntity
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.FamilyMetaEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.SealedDekEnvelopeEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.VaultManifestEntity
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.testutil.TestHelpers
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.storage.LocalBlobStore
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.security.MessageDigest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BackupServiceAndContainerTest {
    @get:Rule
    val tempDir = TemporaryFolder()

    private lateinit var sourceDb: SvakaDatabase
    private lateinit var restoreDb: SvakaDatabase
    private lateinit var sourceBlobs: LocalBlobStore
    private lateinit var restoreBlobs: LocalBlobStore

    @Before
    fun setUp() {
        val app = RuntimeEnvironment.getApplication()
        sourceDb = TestHelpers.createInMemoryDb(app)
        restoreDb = TestHelpers.createInMemoryDb(app)
        sourceBlobs = LocalBlobStore(tempDir.newFolder("src-blobs"), sourceDb)
        restoreBlobs = LocalBlobStore(tempDir.newFolder("dst-blobs"), restoreDb)
        sourceBlobs.committedDir.mkdirs()
        restoreBlobs.committedDir.mkdirs()
    }

    @After
    fun tearDown() {
        sourceDb.close()
        restoreDb.close()
    }

    @Test
    fun backupServiceRoundTripsBlobsManifestsSettingsAndReSealsDeksWithoutTouchingRosterRevocations() {
        val container = BackupContainer(kdf = TestHelpers::jvmTestKdf)
        val sourceSvc = BackupService(sourceDb, sourceBlobs, container, clock = { 1_700_000_000_000L })
        val restoreSvc = BackupService(restoreDb, restoreBlobs, container, clock = { 1_700_000_000_000L })

        val oldEnvelopeHandle = VaultCrypto.generateEnvelopeKeyPair()
        val oldKeysetBytes = ByteArrayOutputStream().also {
            @Suppress("DEPRECATION")
            CleartextKeysetHandle.write(oldEnvelopeHandle, BinaryKeysetWriter.withOutputStream(it))
        }.toByteArray()
        val newEnvelopeHandle = VaultCrypto.generateEnvelopeKeyPair()
        val newPublic = VaultCrypto.hybridEncrypt(newEnvelopeHandle.publicKeysetHandle)

        val blobId = "0123456789abcdef0123456789abcdef"
        val blobCipher = ByteArray(4096) { (it and 0xff).toByte() }
        val blobSha = MessageDigest.getInstance("SHA-256").digest(blobCipher)
        File(sourceBlobs.committedDir, "$blobId.svblob").writeBytes(blobCipher)
        sourceDb.vaultDao().insertBlobIfAbsent(BlobEntity(blobId, blobSha, blobCipher.size.toLong(), 100L))

        val dek = TestHelpers.deterministicBytes(32, 0x33)
        val sealedDek = VaultCrypto.sealDek(VaultCrypto.hybridEncrypt(oldEnvelopeHandle.publicKeysetHandle), blobId, dek)
        sourceDb.vaultDao().upsertSealedDek(
            SealedDekEnvelopeEntity(blobId, sealedDek, VaultCrypto.keyEnvelopeAad(blobId), 101L),
        )

        val fileId = TestHelpers.deterministicBytes(16, 0x44)
        val versionId = TestHelpers.deterministicBytes(32, 0x55)
        val devId = TestHelpers.deterministicBytes(32, 0x66)
        val writerMemberId = TestHelpers.deterministicBytes(16, 0x77)
        sourceDb.rosterDao().upsertMember(
            MemberEntity(memberId = writerMemberId, role = 3, status = 1, displayName = "Tester", profileDelegation = ByteArray(0)),
        )
        sourceDb.rosterDao().upsertDevice(
            DeviceEntity(
                deviceId = devId,
                memberId = writerMemberId,
                keystorePubkeySec1 = ByteArray(65) { if (it == 0) 4 else 1 },
                transportPubkey = ByteArray(32),
                transportKeyCert = ByteArray(1),
                securityLevel = 1,
                bootState = 0,
                attestedAtMs = 100L,
                crlCheckedAtMs = 100L,
                status = 1,
            ),
        )
        val manifestCbor = CanonicalCbor.encode(
            CborMapBuilder()
                .put(1, 1)
                .put(2, fileId)
                .put(3, versionId)
                .put(4, blobId)
                .put(5, "passport.pdf")
                .put(6, "application/pdf")
                .put(7, 2048L)
                .put(8, blobCipher.size.toLong())
                .put(9, blobSha)
                .put(10, 1)
                .put(11, "/")
                .put(12, devId)
                .put(13, 102L)
                .build(),
        )
        sourceDb.vaultDao().insertManifestIfAbsent(
            VaultManifestEntity(
                fileVersionId = versionId,
                fileId = fileId,
                parentVersionHash = null,
                scopeType = 1,
                scopeOwnerMemberId = null,
                folderPath = "/",
                filename = "passport.pdf",
                mimeType = "application/pdf",
                plainSizeBytes = 2048L,
                cipherSizeBytes = blobCipher.size.toLong(),
                cipherSha256 = blobSha,
                blobId = blobId,
                writerDeviceId = devId,
                createdAtMs = 102L,
                tombstone = 0,
                purgeAfterMs = null,
                manifestCbor = manifestCbor,
                manifestHash = BackupService.sha256(manifestCbor),
            ),
        )

        // Seed a live REVOKED device in restoreDb; restore must never overwrite live revocations.
        val revokedDevId = TestHelpers.deterministicBytes(32, 0x77)
        val memberId = TestHelpers.deterministicBytes(16, 0x88)
        restoreDb.rosterDao().insertFamilyMeta(
            FamilyMetaEntity(ByteArray(16), ByteArray(32), ByteArray(0), 2L, ByteArray(32)),
        )
        restoreDb.rosterDao().upsertMember(
            MemberEntity(
                memberId = memberId,
                role = 1,
                status = 1,
                displayName = "Alice",
                profileDelegation = ByteArray(0),
            ),
        )
        val revokedStatus = 2
        restoreDb.rosterDao().upsertDevice(
            DeviceEntity(
                deviceId = revokedDevId,
                memberId = memberId,
                keystorePubkeySec1 = ByteArray(65),
                transportPubkey = ByteArray(32),
                transportKeyCert = ByteArray(0),
                securityLevel = 1,
                bootState = 1,
                attestedAtMs = 10L,
                crlCheckedAtMs = 10L,
                status = revokedStatus,
            ),
        )

        val restoreWriterMemberId = TestHelpers.deterministicBytes(16, 0x99)
        restoreDb.rosterDao().upsertMember(
            MemberEntity(memberId = restoreWriterMemberId, role = 3, status = 1, displayName = "Writer", profileDelegation = ByteArray(0)),
        )
        restoreDb.rosterDao().upsertDevice(
            DeviceEntity(
                deviceId = devId,
                memberId = restoreWriterMemberId,
                keystorePubkeySec1 = ByteArray(65) { if (it == 0) 4 else 1 },
                transportPubkey = ByteArray(32),
                transportKeyCert = ByteArray(1),
                securityLevel = 1,
                bootState = 0,
                attestedAtMs = 100L,
                crlCheckedAtMs = 100L,
                status = 1,
            ),
        )

        val transport = Ed25519Transport.generate()
        val passphrase = "correct horse battery staple".toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        val writeRes = sourceSvc.writeBackup(
            sink = out,
            passphrase = passphrase,
            settings = mapOf("oledBlack" to "true", "lockMode" to "STRICT"),
            rosterMarker = ByteArray(16) { 0x09 },
            transportSign = { Ed25519Transport.sign(transport.privateSeed, it) },
            envelopeKeysetBytes = oldKeysetBytes,
        )
        assertTrue(writeRes.bytesWritten > BackupHeader.HEADER_BYTES)
        assertEquals(7L, writeRes.recordCount)

        var appliedSettings: Map<String, String> = emptyMap()
        val report = restoreSvc.restoreBackup(
            source = ByteArrayInputStream(out.toByteArray()),
            passphrase = passphrase,
            expectedTransportPub = transport.publicKey,
            allowUnknownSigner = false,
            applySettings = { appliedSettings = it },
            restoreEnvelopePublic = { newPublic },
        )
        assertEquals(7L, report.recordCount)
        assertTrue(report.headerSignerKnown)
        assertEquals("true", appliedSettings["oledBlack"])
        assertEquals("STRICT", appliedSettings["lockMode"])

        // Blob file and manifest committed atomically, DEK re-sealed to newEnvelopeHandle
        assertTrue(File(restoreBlobs.committedDir, "$blobId.svblob").readBytes().contentEquals(blobCipher))
        assertEquals("passport.pdf", restoreDb.vaultDao().manifest(versionId)?.filename)
        val restoredDekEntity = restoreDb.vaultDao().sealedDek(blobId)
        assertNotNull(restoredDekEntity)
        val openedDek = VaultCrypto.openDek(VaultCrypto.hybridDecrypt(newEnvelopeHandle), blobId, restoredDekEntity!!.sealedDek)
        assertArrayEquals(dek, openedDek)

        // Live device revocation survived restore untouched
        assertEquals(2, restoreDb.rosterDao().device(revokedDevId)?.status)
    }

    @Test
    fun stagingSinkMatchesSequentialAndBoundedLookaheadChunksAndZeroizesEnvelopeKeyset() {
        val sink = BackupService.StagingSink(restoreDb, restoreBlobs, applySettings = {})
        val header = BackupHeader(ByteArray(16), 64 * 1024, 3, 1, 3, 0, 86, ByteArray(64))
        sink.beginRestore(header)

        // Keep an explicit reference via reflection to verify `finally` zeroizes envelopeKeysetBytes.
        val keysetBytes = ByteArray(48) { (it + 1).toByte() }
        sink.writeRecord(
            BackupRecordType.VAULT_ENVELOPE_KEYSET,
            BackupService.sha256("envelope-keyset".toByteArray()),
            keysetBytes,
            0L,
        )

        val field = BackupService.StagingSink::class.java.getDeclaredField("envelopeKeysetBytes")
        field.isAccessible = true
        val stagedKeysetRef = field.get(sink) as ByteArray
        assertTrue(stagedKeysetRef.any { it != 0.toByte() })

        // Write blob meta + chunk 0 + chunk 1
        val blobId = "fedcba9876543210fedcba9876543210"
        val c0 = ByteArray(1024) { 0x11 }
        val c1 = ByteArray(512) { 0x22 }
        val fullHash = BackupService.sha256(c0 + c1)
        val metaPayload = CanonicalCbor.encode(
            CborMapBuilder().put(1, blobId).put(2, fullHash).put(3, 1536L).put(4, 2L).put(5, 50L).build(),
        )
        sink.writeRecord(BackupRecordType.BLOB_CHUNK, BackupService.sha256("blob-meta:$blobId".toByteArray()), metaPayload, 1L)
        sink.writeRecord(BackupRecordType.BLOB_CHUNK, BackupService.sha256(BackupService.chunkIdBytes(blobId, 0L)), c0, 2L)
        sink.writeRecord(BackupRecordType.BLOB_CHUNK, BackupService.sha256(BackupService.chunkIdBytes(blobId, 1L)), c1, 3L)

        // Verify a chunk beyond MAX_CHUNK_LOOKAHEAD (64) is rejected quickly without O(N^2) brute force.
        val farChunkEx = assertThrows(BackupException::class.java) {
            sink.writeRecord(
                BackupRecordType.BLOB_CHUNK,
                BackupService.sha256(BackupService.chunkIdBytes(blobId, 200L)),
                ByteArray(8),
                4L,
            )
        }
        assertEquals(ErrorCode.WIRE_MALFORMED, farChunkEx.code)

        sink.commitRestore()
        assertTrue(stagedKeysetRef.all { it == 0.toByte() })

        // Also check abortRestore zeroizes envelopeKeysetBytes
        val sink2 = BackupService.StagingSink(restoreDb, restoreBlobs, applySettings = {})
        sink2.writeRecord(
            BackupRecordType.VAULT_ENVELOPE_KEYSET,
            BackupService.sha256("envelope-keyset".toByteArray()),
            ByteArray(32) { 0x42 },
            0L,
        )
        val stagedRef2 = field.get(sink2) as ByteArray
        sink2.abortRestore()
        assertTrue(stagedRef2.all { it == 0.toByte() })
    }

    @Test
    fun backupContainerRejectsUnsafeKdfParamsAndTamperedCiphertextWithoutCommittingSink() {
        val container = BackupContainer(kdf = TestHelpers::jvmTestKdf)
        val transport = Ed25519Transport.generate()
        val pass = "a-very-strong-passphrase".toByteArray()

        // Unsafe KDF params rejected before writing
        val badWrite = assertThrows(BackupException::class.java) {
            container.write(
                ByteArrayOutputStream(),
                emptyList(),
                BackupContainer.WriteOptions(
                    passphrase = pass,
                    scopeFlags = 1,
                    memoryKiB = 1024,
                    iterations = 1,
                    transportSign = { Ed25519Transport.sign(transport.privateSeed, it) },
                ),
            )
        }
        assertEquals(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, badWrite.code)

        // Valid write, then tamper ciphertext -> sink must abort, never commit
        val recordBytes = "hello-backup".toByteArray()
        val out = ByteArrayOutputStream()
        container.write(
            out,
            listOf(
                BackupRecordSource(
                    BackupRecordType.SETTINGS_SELF_SYNC,
                    TestHelpers.deterministicBytes(32, 0x01),
                    recordBytes.size.toLong(),
                ) { ByteArrayInputStream(recordBytes) },
            ),
            BackupContainer.WriteOptions(
                passphrase = pass,
                scopeFlags = 1,
                transportSign = { Ed25519Transport.sign(transport.privateSeed, it) },
            ),
        )
        val tampered = out.toByteArray()
        tampered[tampered.size - 10] = (tampered[tampered.size - 10].toInt() xor 0xff).toByte()

        var committed = false
        var aborted = false
        val probeSink = object : BackupRestoreSink {
            override fun beginRestore(header: BackupHeader) = Unit

            override fun writeRecord(type: BackupRecordType, itemId: ByteArray, payload: ByteArray, recordIndex: Long) = Unit

            override fun commitRestore() {
                committed = true
            }

            override fun abortRestore() {
                aborted = true
            }
        }
        val ex = assertThrows(BackupException::class.java) {
            container.verifyBackup(ByteArrayInputStream(tampered), pass, probeSink, transport.publicKey, allowUnknownSigner = false)
        }
        assertEquals(ErrorCode.BACKUP_AUTH_FAILED, ex.code)
        assertTrue(aborted)
        assertEquals(false, committed)

        // Crafted header with excessive memoryKiB rejected before KDF executes
        val forgedHeader = tampered.copyOf()
        ByteBuffer.wrap(forgedHeader).putInt(8 + 2 + 16, Int.MAX_VALUE)
        val kdfEx = assertThrows(BackupException::class.java) {
            container.readHeader(ByteArrayInputStream(forgedHeader))
        }
        assertEquals(ErrorCode.BACKUP_KDF_PARAMS_UNSAFE, kdfEx.code)
    }
}
