package com.svaka.messenger.messaging

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.FamilyMetaEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.ArtifactKind
import com.svaka.messenger.nativebridge.GroupMeta
import com.svaka.messenger.nativebridge.KeyPackageBatch
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.OutboundMlsArtifact
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.nativebridge.StagedTxToken
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.roster.SafetyNumbers
import com.svaka.messenger.transport.RelayEnvelope
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class LiveMlsSessionManagerTest {
    private lateinit var db: SvakaDatabase
    private val localKp = P256.generateKeyPair()
    private val localPub = P256.encode(localKp.public).uncompressed
    private val localDevId = P256.deviceId(localPub)
    private val localMemberId = ByteArray(16) { 0x2a }
    private val transport = Ed25519Transport.generate()
    private val handle = MlsClientHandle(42)

    private val capturedPlaintexts = mutableListOf<ByteArray>()
    private val stagedByToken = HashMap<Long, StagedOutcome>()
    private val groupMembers = HashMap<String, List<ByteArray>>()
    private var tokenSeq = 1L

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private val fakeEngine = object : MlsEngine {
        override fun createClient(deviceId: ByteArray, initialStateBlob: ByteArray?) = Result.success(handle)

        override fun closeClient(handle: MlsClientHandle) = Unit

        override fun generateKeyPackages(handle: MlsClientHandle, count: Int) = Result.success(KeyPackageBatch(emptyList(), ByteArray(0)))

        override fun stageCreateGroup(h: MlsClientHandle, g: ByteArray, k: List<ByteArray>, c: ByteArray): Result<StagedOutcome> {
            groupMembers[hex(g)] = listOf(localDevId)
            return Result.success(outcome(g, c, true, 0, 1, listOf(localDevId), emptyList()))
        }

        override fun stageJoinFromWelcome(h: MlsClientHandle, w: ByteArray, c: ByteArray) = Result.failure<StagedOutcome>(UnsupportedOperationException())

        override fun stageOutgoingApplication(h: MlsClientHandle, g: ByteArray, p: ByteArray, c: ByteArray): Result<StagedOutcome> {
            capturedPlaintexts.add(p.copyOf())
            val row = db.messagingDao().groupStateByConversation(c)
            val base = row?.storageVersion ?: 0L
            val after = groupMembers[hex(g)] ?: listOf(localDevId)
            val artifact = OutboundMlsArtifact(ArtifactKind.APPLICATION, p.copyOf(), emptyList())
            return Result.success(outcome(g, c, false, base, base + 1, after, listOf(artifact)))
        }

        override fun stageProcessIncoming(h: MlsClientHandle, g: ByteArray, m: ByteArray, c: ByteArray) = Result.failure<StagedOutcome>(UnsupportedOperationException())

        override fun stageAddMembers(h: MlsClientHandle, g: ByteArray, k: List<ByteArray>, c: ByteArray) = Result.failure<StagedOutcome>(UnsupportedOperationException())

        override fun stageRemoveDevices(h: MlsClientHandle, g: ByteArray, t: List<ByteArray>, c: ByteArray) = Result.failure<StagedOutcome>(UnsupportedOperationException())

        override fun stageSelfUpdate(h: MlsClientHandle, g: ByteArray, c: ByteArray) = Result.failure<StagedOutcome>(UnsupportedOperationException())

        override fun commitStaged(h: MlsClientHandle, t: StagedTxToken): Result<GroupMeta> {
            val o = stagedByToken.remove(t.token) ?: return Result.failure(IllegalStateException("unknown token"))
            return Result.success(GroupMeta(o.groupId, 1uL, o.nextStorageVersion, 0, ByteArray(32), o.afterDeviceIds))
        }

        override fun abortStaged(h: MlsClientHandle, t: StagedTxToken) {
            stagedByToken.remove(t.token)
        }

        override fun reloadGroupFromStorage(h: MlsClientHandle, g: ByteArray, v: Long, p: ByteArray): Result<GroupMeta> =
            Result.success(GroupMeta(g, 1uL, v, 0, ByteArray(32), groupMembers[hex(g)] ?: emptyList()))

        override fun inspectTreeDeviceIds(h: MlsClientHandle, g: ByteArray) = Result.success(groupMembers[hex(g)] ?: emptyList())

        override fun currentGroupAuthenticator(h: MlsClientHandle, g: ByteArray) = Result.success(ByteArray(32))

        override fun exportState(h: MlsClientHandle) = Result.success(ByteArray(0))

        private fun outcome(g: ByteArray, c: ByteArray, newGroup: Boolean, base: Long, next: Long, after: List<ByteArray>, artifacts: List<OutboundMlsArtifact>): StagedOutcome {
            val tok = tokenSeq++
            val o = StagedOutcome(
                StagedTxToken(tok), g, c, newGroup, base, next, 1uL, null, null,
                if (newGroup) emptyList() else after, after, emptyList(), artifacts,
                byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'K'.code.toByte(), '1'.code.toByte(), next.toByte()),
                emptyList(), false, null, null,
            )
            stagedByToken[tok] = o
            return o
        }
    }

    private fun roster(): RosterStateView = RosterStateView(
        listOf(RosterMemberView(localMemberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE)),
        listOf(RosterDeviceView(localDevId, localMemberId, localPub, DeviceStatus.ACTIVE)),
        FamilyPolicy(1, 1, listOf(localDevId)),
        ByteArray(32) { 3 },
    )

    private lateinit var manager: LiveMlsSessionManager

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        db.rosterDao().insertFamilyMeta(FamilyMetaEntity(ByteArray(16) { 1 }, ByteArray(32) { 2 }, byteArrayOf(1), 1, ByteArray(32) { 3 }))
        db.rosterDao().upsertMember(MemberEntity(localMemberId, 3, 1, "Founder", null, byteArrayOf(1)))
        db.rosterDao().upsertDevice(
            DeviceEntity(localDevId, localMemberId, localPub, ByteArray(32) { 4 }, byteArrayOf(5), 1, 0, 1, 1, 1),
        )
        manager = LiveMlsSessionManager(
            databaseProvider = { db },
            engineProvider = { fakeEngine },
            handleFactory = { handle },
            localDeviceIdProvider = { localDevId },
            localMemberIdProvider = { localMemberId },
            signLocalDevice = { msg -> P256.signRaw(localKp.private, msg) },
            signTransport = { msg -> Ed25519Transport.sign(transport.privateSeed, msg) },
            rosterViewProvider = ::roster,
            clock = { 50_000L },
        )
    }

    @After
    fun tearDown() = db.close()

    @Test
    fun ensure_family_conversation_idempotent_and_send_text_persists_message_outbox_relay_envelope() {
        val conv1 = manager.ensureFamilyConversation()
        val conv2 = manager.ensureFamilyConversation()
        assertArrayEquals(conv1, conv2)
        assertEquals(1, db.messagingDao().familyConversation()!!.let { 1 })

        val sent = manager.sendText(conv1, "Hello family")
        assertEquals("Hello family", sent.textBody())
        assertEquals(1, db.messagingDao().message(sent.msgId)!!.isOutgoing)
        val outbox = db.mlsDao().outboxRows()
        assertEquals(1, outbox.size)
        val relay = RelayEnvelope.decodeAndVerify(
            outbox[0].outerEnvelopeBytes, 50L,
            transportPublicKeyFor = { id -> if (id.contentEquals(localDevId)) transport.publicKey else null },
        )
        assertEquals(1L, relay.originSeq)
        assertArrayEquals(sent.encode().copyOfRange(0, 16), relay.mlsCiphertextBytes.copyOfRange(0, 16))

        val sent2 = manager.sendText(conv1, "Second message")
        assertEquals(sent.lamportClock + 1, sent2.lamportClock)
        assertEquals(2, db.mlsDao().outboxRows().size)
    }

    @Test
    fun delete_for_everyone_sends_tombstone_and_purges_local_content_and_fts() {
        val convId = manager.ensureFamilyConversation()
        val sent = manager.sendText(convId, "Delete me everywhere")
        assertEquals(1, manager.coordinator().searchText("Delete").size)

        manager.deleteForEveryone(convId, sent.msgId)
        val row = db.messagingDao().message(sent.msgId)!!
        assertNull(row.textBody)
        assertEquals(MlsMessageCoordinator.TOMBSTONE_DELETED_MARKER, row.deletedMarker)
        assertEquals(0, manager.coordinator().searchText("Delete").size)

        val tombstoneEnv = capturedPlaintexts.map { AppEnvelope.decode(it) }.last { it.kind == AppEnvelopeKind.DELETE_TOMBSTONE }
        assertArrayEquals(sent.msgId, TombstoneBody.decode(tombstoneEnv.bodyBytes).targetMsgId)
    }

    @Test
    fun delete_for_me_unlinks_blob_refs_and_read_receipts_and_safety_ack_persist() {
        val convId = manager.ensureFamilyConversation()
        val sent = manager.sendText(convId, "Local only delete")
        db.vaultDao().insertBlobReferenceIfAbsent(
            com.svaka.messenger.data.db.BlobReferenceEntity(1, sent.msgId, "123e4567-e89b-12d3-a456-426614174000", 1),
        )
        manager.deleteForMe(sent.msgId)
        assertNull(db.messagingDao().message(sent.msgId))
        assertEquals(0, db.vaultDao().referenceCount("123e4567-e89b-12d3-a456-426614174000"))
        assertEquals(0, manager.coordinator().searchText("Local").size)

        manager.setReadReceipts(convId, enabled = true)
        assertEquals(1, db.mlsDao().conversation(convId)!!.readReceiptsEnabled)
        manager.acknowledgeSafety(convId, nowMs = 60_000L)
        val verifs = db.rosterDao().safetyVerifications(localMemberId)
        assertEquals(1, verifs.size)
        assertArrayEquals(SafetyNumbers.pubkeysSetHash(listOf(localPub)), verifs[0].pubkeysSetHash)
    }
}
