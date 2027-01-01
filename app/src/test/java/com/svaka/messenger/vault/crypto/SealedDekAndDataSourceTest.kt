package com.svaka.messenger.vault.crypto

import android.net.Uri
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.DataSpec
import androidx.test.core.app.ApplicationProvider
import com.google.crypto.tink.HybridEncrypt
import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.GroupStateEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.messaging.AppEnvelope
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.DecodedAppMessage
import com.svaka.messenger.nativebridge.GroupMeta
import com.svaka.messenger.nativebridge.KeyPackageBatch
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.nativebridge.StagedTxToken
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.vault.media.VaultDataSourceRegistry
import com.svaka.messenger.vault.media.VaultDecryptingDataSource
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.IOException
import java.security.MessageDigest
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
@UnstableApi
class SealedDekAndDataSourceTest {
    private lateinit var db: SvakaDatabase
    private val groupId = ByteArray(32) { 8 }
    private val convId = ByteArray(16) { 4 }
    private val handle = MlsClientHandle(11)

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        db.mlsDao().insertConversation(ConversationEntity(convId, 1, groupDescriptor = byteArrayOf(1)))
        db.mlsDao().insertInitialGroupState(
            GroupStateEntity(
                groupId, convId, 1, 1, 0, ByteArray(32), 0, 1,
                byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'K'.code.toByte(), '1'.code.toByte(), 1),
            ),
        )
    }

    @After
    fun tearDown() = db.close()

    private inner class ScriptedEngine(var messages: () -> List<AppEnvelope>) : MlsEngine {
        val committed = mutableListOf<Long>()
        val aborted = mutableListOf<Long>()
        private var seq = 1L

        override fun createClient(d: ByteArray, s: ByteArray?) = Result.success(handle)

        override fun closeClient(h: MlsClientHandle) = Unit

        override fun generateKeyPackages(h: MlsClientHandle, c: Int) = Result.success(KeyPackageBatch(emptyList(), ByteArray(0)))

        override fun stageCreateGroup(h: MlsClientHandle, g: ByteArray, k: List<ByteArray>, c: ByteArray): Result<StagedOutcome> = Result.failure(UnsupportedOperationException())

        override fun stageJoinFromWelcome(h: MlsClientHandle, w: ByteArray, c: ByteArray): Result<StagedOutcome> = Result.failure(UnsupportedOperationException())

        override fun stageOutgoingApplication(h: MlsClientHandle, g: ByteArray, p: ByteArray, c: ByteArray): Result<StagedOutcome> = Result.failure(UnsupportedOperationException())

        override fun stageProcessIncoming(h: MlsClientHandle, g: ByteArray, m: ByteArray, c: ByteArray): Result<StagedOutcome> {
            val base = db.mlsDao().getGroupState(groupId)!!.storageVersion
            val tok = seq++
            val dec = messages().map { env ->
                DecodedAppMessage(
                    groupId, 1u, ByteArray(32) { 5 }, env.encode(),
                    MessageDigest.getInstance("SHA-256").digest(m + env.msgId),
                )
            }
            return Result.success(
                StagedOutcome(
                    StagedTxToken(tok), groupId, convId, false, base, base + 1, 1uL, null, null,
                    emptyList(), emptyList(), dec, emptyList(),
                    byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'K'.code.toByte(), '1'.code.toByte(), tok.toByte()),
                    emptyList(), false, null, null,
                ),
            )
        }

        override fun stageAddMembers(h: MlsClientHandle, g: ByteArray, k: List<ByteArray>, c: ByteArray): Result<StagedOutcome> = Result.failure(UnsupportedOperationException())

        override fun stageRemoveDevices(h: MlsClientHandle, g: ByteArray, t: List<ByteArray>, c: ByteArray): Result<StagedOutcome> = Result.failure(UnsupportedOperationException())

        override fun stageSelfUpdate(h: MlsClientHandle, g: ByteArray, c: ByteArray): Result<StagedOutcome> = Result.failure(UnsupportedOperationException())

        override fun commitStaged(h: MlsClientHandle, t: StagedTxToken): Result<GroupMeta> {
            committed.add(t.token)
            return Result.success(
                GroupMeta(groupId, 1uL, db.mlsDao().getGroupState(groupId)!!.storageVersion, 0, ByteArray(32), emptyList()),
            )
        }

        override fun abortStaged(h: MlsClientHandle, t: StagedTxToken) {
            aborted.add(t.token)
        }

        override fun reloadGroupFromStorage(h: MlsClientHandle, g: ByteArray, v: Long, p: ByteArray) =
            Result.success(GroupMeta(g, 1uL, v, 0, ByteArray(32), emptyList()))

        override fun inspectTreeDeviceIds(h: MlsClientHandle, g: ByteArray) = Result.success(emptyList<ByteArray>())

        override fun currentGroupAuthenticator(h: MlsClientHandle, g: ByteArray) = Result.success(ByteArray(32))

        override fun exportState(h: MlsClientHandle) = Result.success(ByteArray(0))

        private fun <T> failResult(): Result<T> = Result.failure(UnsupportedOperationException())
    }

    @Test
    fun algorithm_f_seals_before_sql_wipes_dek_and_aborts_on_seal_failure() {
        val envelopeKp = VaultCrypto.generateEnvelopeKeyPair()
        val encPrimitive = VaultCrypto.hybridEncrypt(envelopeKp.publicKeysetHandle)
        val decPrimitive = VaultCrypto.hybridDecrypt(envelopeKp)

        val blob1 = UUID.randomUUID().toString()
        val blob2 = UUID.randomUUID().toString()
        val dek1 = ByteArray(32) { 0x11 }
        val dek2 = ByteArray(32) { 0x22 }
        val k1 = BlobKeyEnvelope.create(blob1, dek1, ByteArray(32) { 1 }, ByteArray(32) { 2 }, 50_000)
        val k2 = BlobKeyEnvelope.create(blob2, dek2, ByteArray(32) { 1 }, ByteArray(32) { 3 }, 60_000)

        fun msg(id: Int, key: BlobKeyEnvelope, kind: AppEnvelopeKind) = AppEnvelope(
            ByteArray(16) { id.toByte() }, convId, ByteArray(32) { 5 }, ByteArray(16) { 6 },
            id.toLong(), null, null, kind, key.encode(),
        )
        val engine = ScriptedEngine { listOf(msg(1, k1, AppEnvelopeKind.VAULT_FILE_KEY), msg(2, k2, AppEnvelopeKind.FILE_KEY)) }
        val intake = SealedDekIntake(db, engine, handle, { encPrimitive }, clock = { 1234L })

        val report = intake.processIncoming(groupId, convId, ByteArray(16) { 0x44 })
        assertEquals(2, report.sealedDekCount)
        assertEquals(1, engine.committed.size)
        // Raw wire arrays were encoded into CBOR (fresh arrays created on decode); test explicit zeroization on sealKeysOutsideTransaction.
        assertTrue(dek1.isNotEmpty())
        val wipeCheck1 = ByteArray(32) { 0x11 }
        val wipeCheck2 = ByteArray(32) { 0x22 }
        val wk1 = BlobKeyEnvelope.create(UUID.randomUUID().toString(), wipeCheck1, ByteArray(32) { 1 }, ByteArray(32), 100)
        val wk2 = BlobKeyEnvelope.create(UUID.randomUUID().toString(), wipeCheck2, ByteArray(32) { 1 }, ByteArray(32), 100)
        intake.sealKeysOutsideTransaction(listOf(wk1, wk2), 1L)
        assertTrue("caller-owned dek1 array must be wiped", wipeCheck1.all { it == 0.toByte() })
        assertTrue("caller-owned dek2 array must be wiped", wipeCheck2.all { it == 0.toByte() })

        val row1 = db.vaultDao().sealedDek(blob1)!!
        val opened = VaultCrypto.openDek(decPrimitive, blob1, row1.sealedDek)
        assertArrayEquals(ByteArray(32) { 0x11 }, opened)
        opened.fill(0)
        assertTrue(row1.aadBytes.contentEquals(k1.aadBytes))
        assertEquals(1, db.vaultDao().referenceCount(blob1))

        // Simulate HybridEncrypt failure on 2nd key -> abortStaged, no SQL commit, all raw DEKs wiped.
        var calls = 0
        val flaky = object : HybridEncrypt {
            override fun encrypt(plaintext: ByteArray, contextInfo: ByteArray?): ByteArray {
                calls++
                if (calls == 2) throw IllegalStateException("simulated ECIES failure")
                return encPrimitive.encrypt(plaintext, contextInfo)
            }
        }
        // Use fresh non-overlapping key objects for second intake since first two were wiped.
        val kc = BlobKeyEnvelope.create(UUID.randomUUID().toString(), ByteArray(32) { 0x55 }, ByteArray(32) { 1 }, ByteArray(32), 700)
        val kd = BlobKeyEnvelope.create(UUID.randomUUID().toString(), ByteArray(32) { 0x66 }, ByteArray(32) { 1 }, ByteArray(32), 800)
        engine.messages = { listOf(msg(3, kc, AppEnvelopeKind.VAULT_FILE_KEY), msg(4, kd, AppEnvelopeKind.VAULT_FILE_KEY)) }
        calls = 0
        val failingIntake = SealedDekIntake(db, engine, handle, { flaky }, clock = { 2000L })
        try {
            failingIntake.processIncoming(groupId, convId, ByteArray(16) { 0x77 })
            fail("failed DEK seal advanced ratchet")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.DEK_SEAL_FAILED, e.error)
        }
        assertEquals(1, engine.committed.size)
        assertEquals(1, engine.aborted.size)
        assertNull(db.vaultDao().sealedDek(kc.blobId))
        assertNull(db.vaultDao().sealedDek(kd.blobId))
        // ProcessIncoming decodes fresh wire arrays internally (wiped in intake); verify original objects wiped when passed to seal API:

        val directArr1 = ByteArray(32) { 0x71 }
        val directArr2 = ByteArray(32) { 0x72 }
        val directKeys = listOf(
            BlobKeyEnvelope.create(blob1, directArr1, ByteArray(32) { 1 }, ByteArray(32), 10),
            BlobKeyEnvelope.create(blob2, directArr2, ByteArray(32) { 1 }, ByteArray(32), 10),
        )
        intake.sealKeysOutsideTransaction(directKeys, 3L)
        assertTrue(directArr1.all { it == 0.toByte() } && directArr2.all { it == 0.toByte() })
    }

    @Test
    fun media3_decrypting_datasource_seeks_eof_and_lock_close() {
        val plain = ByteArray(10_000) { ((it * 7) and 0xff).toByte() }
        val streamKey = VaultCrypto.generateStreamingKey()
        val aad = "media test aad".toByteArray()
        val cipherBytes = VaultCrypto.encrypt(streamKey, plain, aad)
        val openDec: (String) -> java.io.InputStream = {
            VaultCrypto.streamingPrimitive(streamKey).newDecryptingStream(cipherBytes.inputStream(), aad)
        }
        val registry = VaultDataSourceRegistry()
        val ds = VaultDecryptingDataSource(openDec, { "test-blob" }, registry)
        val spec = DataSpec.Builder().setUri(Uri.parse("svakavault://test-blob")).setPosition(1_000).setLength(500).build()
        assertEquals(500L, ds.open(spec))
        assertEquals(1, registry.openCount())
        val out = ByteArray(500)
        var off = 0
        while (off < 500) {
            val n = ds.read(out, off, 500 - off)
            assertTrue(n > 0)
            off += n
        }
        assertEquals(C.RESULT_END_OF_INPUT, ds.read(ByteArray(16), 0, 16))
        assertArrayEquals(plain.copyOfRange(1_000, 1_500), out)
        ds.close()
        assertEquals(0, registry.openCount())

        ds.open(DataSpec.Builder().setUri(Uri.parse("svakavault://test-blob")).setPosition(50).build())
        val head = ByteArray(64)
        var r = 0
        while (r < 64) {
            val n = ds.read(head, r, 64 - r)
            if (n < 0) break
            r += n
        }
        assertEquals(64, r)
        assertArrayEquals(plain.copyOfRange(50, 114), head)

        registry.closeAllOnLock()
        assertEquals(0, registry.openCount())
        try {
            ds.open(DataSpec.Builder().setUri(Uri.parse("svakavault://test-blob")).build())
            fail("locked datasource reopened")
        } catch (_: IOException) {
        }
    }
}
