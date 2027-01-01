package com.svaka.messenger.messaging

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.GroupStateEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.ArtifactKind
import com.svaka.messenger.nativebridge.DecodedAppMessage
import com.svaka.messenger.nativebridge.GroupMeta
import com.svaka.messenger.nativebridge.KeyPackageBatch
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.OutboundMlsArtifact
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.nativebridge.StagedTxToken
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.transport.RelayEnvelope
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.atomic.AtomicLong

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MlsMessageCoordinatorTest {
    private lateinit var db: SvakaDatabase
    private val transportKey = Ed25519Transport.generate()
    private val handle = MlsClientHandle(77)

    private val groupId = ByteArray(32) { 0x44 }
    private val convId = ByteArray(16) { 0x22 }

    private val aliceKp = P256.generateKeyPair()
    private val alicePub = P256.encode(aliceKp.public).uncompressed
    private val aliceDev = P256.deviceId(alicePub)
    private val aliceMember = ByteArray(16) { 0x0a }

    private val bobKp = P256.generateKeyPair()
    private val bobPub = P256.encode(bobKp.public).uncompressed
    private val bobDev = P256.deviceId(bobPub)
    private val bobMember = ByteArray(16) { 0x0b }

    private val caraKp = P256.generateKeyPair()
    private val caraPub = P256.encode(caraKp.public).uncompressed
    private val caraDev = P256.deviceId(caraPub)
    private val caraMember = ByteArray(16) { 0x0c }

    private val committedVersions = AtomicLong(1)
    private var stageCounter = 1L
    private val staged = HashMap<Long, StagedOutcome>()
    private val committedTokens = mutableListOf<Long>()
    private val abortedTokens = mutableListOf<Long>()
    private var processCalls = 0
    private var nextIncomingOutcome: ((StagedOutcome) -> StagedOutcome)? = null

    private val fakeEngine = object : MlsEngine {
        override fun createClient(deviceId: ByteArray, initialStateBlob: ByteArray?) = Result.success(handle)

        override fun closeClient(handle: MlsClientHandle) = Unit

        override fun generateKeyPackages(handle: MlsClientHandle, count: Int) = Result.success(KeyPackageBatch(emptyList(), ByteArray(0)))

        override fun stageCreateGroup(h: MlsClientHandle, g: ByteArray, k: List<ByteArray>, c: ByteArray) = Result.success(outcome(true, 0, 1, 0uL, emptyList(), listOf(aliceDev), listOf()))

        override fun stageJoinFromWelcome(h: MlsClientHandle, w: ByteArray, c: ByteArray) = Result.success(outcome(true, 0, 1, 0uL, emptyList(), listOf(), listOf()))

        override fun stageOutgoingApplication(h: MlsClientHandle, g: ByteArray, p: ByteArray, c: ByteArray): Result<StagedOutcome> {
            val base = committedVersions.get()
            val o = outcome(
                false, base, base + 1, 1uL, listOf(aliceDev, bobDev), listOf(aliceDev, bobDev),
                listOf(
                    OutboundMlsArtifact(ArtifactKind.APPLICATION, byteArrayOf(9, 9) + p.copyOfRange(0, minOf(16, p.size)) + byteArrayOf((base + (stageCounter++)).toByte()), listOf()),
                )
            )
            staged[o.txToken.token] = o
            return Result.success(o)
        }

        override fun stageProcessIncoming(h: MlsClientHandle, g: ByteArray, m: ByteArray, c: ByteArray): Result<StagedOutcome> {
            processCalls++
            val base = committedVersions.get()
            val o = outcome(false, base, base + 1, 1uL, listOf(aliceDev, bobDev), listOf(aliceDev, bobDev), listOf())
            val final = nextIncomingOutcome?.invoke(o) ?: o
            staged[final.txToken.token] = final
            return Result.success(final)
        }

        override fun stageAddMembers(h: MlsClientHandle, g: ByteArray, k: List<ByteArray>, c: ByteArray): Result<StagedOutcome> {
            val base = committedVersions.get()
            val o = outcome(
                false, base, base + 1, 2uL, listOf(aliceDev), listOf(aliceDev, bobDev),
                listOf(
                    OutboundMlsArtifact(ArtifactKind.COMMIT, byteArrayOf(7, 7, 7), listOf()),
                    OutboundMlsArtifact(ArtifactKind.WELCOME, byteArrayOf(8, 8, 8), listOf(bobDev)),
                ),
            )
            staged[o.txToken.token] = o
            return Result.success(o)
        }

        override fun stageRemoveDevices(h: MlsClientHandle, g: ByteArray, t: List<ByteArray>, c: ByteArray) = Result.failure<StagedOutcome>(UnsupportedOperationException())

        override fun stageSelfUpdate(h: MlsClientHandle, g: ByteArray, c: ByteArray) = Result.failure<StagedOutcome>(UnsupportedOperationException())

        override fun commitStaged(h: MlsClientHandle, t: StagedTxToken): Result<GroupMeta> {
            committedTokens.add(t.token)
            val o = staged.remove(t.token) ?: return Result.failure(IllegalStateException("token missing"))
            committedVersions.set(o.nextStorageVersion)
            return Result.success(GroupMeta(o.groupId, o.nextEpoch, o.nextStorageVersion, o.commitSeqIfCommit ?: 0, o.commitHashIfCommit ?: ByteArray(32), o.afterDeviceIds))
        }

        override fun abortStaged(h: MlsClientHandle, t: StagedTxToken) {
            abortedTokens.add(t.token)
            staged.remove(t.token)
        }

        override fun reloadGroupFromStorage(h: MlsClientHandle, g: ByteArray, v: Long, p: ByteArray) = Result.success(GroupMeta(g, 1uL, v, 0, ByteArray(32), listOf()))

        override fun inspectTreeDeviceIds(h: MlsClientHandle, g: ByteArray) = Result.success(listOf(aliceDev, bobDev))

        override fun currentGroupAuthenticator(h: MlsClientHandle, g: ByteArray) = Result.success(ByteArray(32))

        override fun exportState(h: MlsClientHandle) = Result.success(ByteArray(0))

        private fun outcome(
            newGroup: Boolean, base: Long, next: Long, epoch: ULong,
            before: List<ByteArray>, after: List<ByteArray>, outbound: List<OutboundMlsArtifact>,
        ) = StagedOutcome(
            txToken = StagedTxToken(stageCounter++), groupId = groupId, conversationId = convId, newGroup = newGroup,
            baseStorageVersion = base, nextStorageVersion = next, nextEpoch = epoch, commitSeqIfCommit = null,
            commitHashIfCommit = null, beforeDeviceIds = before, afterDeviceIds = after, decodedAppMessages = emptyList(),
            outboundArtifacts = outbound,
            statePayloadBytes = byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'K'.code.toByte(), '1'.code.toByte(), (next % 255).toByte()),
            consumedKeyPackageHashes = emptyList(), localCommitPendingMerged = false,
            selfCommitCiphertextHash = null, selfCommitWireBytes = null,
        )
    }

    private fun rosterView() = RosterStateView(
        listOf(
            RosterMemberView(aliceMember, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
            RosterMemberView(bobMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
            RosterMemberView(caraMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
        ),
        listOf(
            RosterDeviceView(aliceDev, aliceMember, alicePub, DeviceStatus.ACTIVE),
            RosterDeviceView(bobDev, bobMember, bobPub, DeviceStatus.ACTIVE),
            RosterDeviceView(caraDev, caraMember, caraPub, DeviceStatus.ACTIVE),
        ),
        FamilyPolicy(1, 1, listOf(aliceDev)),
        ByteArray(32) { 3 },
    )

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        db.mlsDao().insertConversation(
            ConversationEntity(
                conversationId = convId, kind = 2, memberA = aliceMember, memberB = bobMember,
                readReceiptsEnabled = 1, groupDescriptor = byteArrayOf(1),
            ),
        )
        db.mlsDao().insertInitialGroupState(
            GroupStateEntity(
                groupId = groupId, conversationId = convId, storageVersion = 1, epoch = 1, lastCommitSeq = 0,
                lastCommitHash = ByteArray(32), sequencerTerm = 0, stateEncoding = 1,
                statePayload = byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'K'.code.toByte(), '1'.code.toByte(), 1),
            ),
        )
        for ((m, role, p) in listOf(Triple(aliceMember, 3, alicePub), Triple(bobMember, 1, bobPub), Triple(caraMember, 1, caraPub))) {
            val mid = m
            db.rosterDao().upsertMember(MemberEntity(mid, role, 1, "m", null, byteArrayOf(1)))
            val dId = P256.deviceId(p)
            db.rosterDao().upsertDevice(
                DeviceEntity(dId, mid, p, ByteArray(32), byteArrayOf(1), 1, 0, 1, 1, 1),
            )
        }
        // Patch roster device views already match aliceDev/bobDev/caraDev via deviceId(pub).
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun coordinator() = MlsMessageCoordinator(
        database = db, engine = fakeEngine, handle = handle,
        localDeviceId = aliceDev, localMemberId = aliceMember,
        signTransport = { msg -> Ed25519Transport.sign(transportKey.privateSeed, msg) },
        rosterView = ::rosterView,
        clock = { 1_000_000L },
    )

    private fun bobEnvelopeBytes(kind: AppEnvelopeKind, body: ByteArray, msgByte: Int = 1, expiry: Long? = null): ByteArray {
        val env = AppEnvelope(
            msgId = ByteArray(16) { msgByte.toByte() }, conversationId = convId, senderDeviceId = bobDev,
            senderMemberId = bobMember, lamportClock = 10, replyToMsgId = null, expiresAtUnixMs = expiry,
            kind = kind, bodyBytes = body,
        )
        return env.encode()
    }

    private fun scriptDecoded(mls: ByteArray, payload: ByteArray, senderLeafDev: ByteArray = bobDev, commit: Boolean = false, afterIds: List<ByteArray>? = null) {
        nextIncomingOutcome = { base ->
            val hashes = MlsMessageCoordinator.sha256(mls)
            base.copy(
                commitSeqIfCommit = if (commit) (db.mlsDao().getGroupState(groupId)!!.lastCommitSeq + 1) else null,
                commitHashIfCommit = if (commit) hashes else null,
                afterDeviceIds = afterIds ?: base.afterDeviceIds,
                beforeDeviceIds = base.beforeDeviceIds,
                decodedAppMessages = if (commit) {
                    emptyList()
                } else {
                    listOf(
                        DecodedAppMessage(groupId, 1u, senderLeafDev, payload, hashes),
                    )
                },
                selfCommitWireBytes = if (commit) mls else null,
            )
        }
    }

    private fun StagedOutcome.copy(
        commitSeqIfCommit: Long? = this.commitSeqIfCommit,
        commitHashIfCommit: ByteArray? = this.commitHashIfCommit,
        afterDeviceIds: List<ByteArray> = this.afterDeviceIds,
        beforeDeviceIds: List<ByteArray> = this.beforeDeviceIds,
        decodedAppMessages: List<DecodedAppMessage> = this.decodedAppMessages,
        selfCommitWireBytes: ByteArray? = this.selfCommitWireBytes,
    ) = StagedOutcome(
        txToken, groupId, conversationId, newGroup, baseStorageVersion, nextStorageVersion, nextEpoch,
        commitSeqIfCommit, commitHashIfCommit, beforeDeviceIds, afterDeviceIds, decodedAppMessages,
        outboundArtifacts, statePayloadBytes, consumedKeyPackageHashes, localCommitPendingMerged,
        selfCommitCiphertextHash, selfCommitWireBytes,
    )

    @Test
    fun send_text_writes_outbox_relay_envelope_fts_and_increments_lamport() {
        val coord = coordinator()
        val sent1 = coord.sendText(groupId, convId, "Dinner at 7")
        assertEquals(1L, sent1.lamportClock)
        val sent2 = coord.sendText(groupId, convId, "Bring bread")
        assertEquals(2L, sent2.lamportClock)

        val row1 = db.messagingDao().message(sent1.msgId)!!
        assertEquals(1, row1.isOutgoing)
        assertEquals(DeliveryState.QUEUED_LOCAL.wire, row1.deliveryState)
        assertEquals("Dinner at 7", row1.textBody)

        val ob = db.mlsDao().outboxRows().filter { it.targetKind == OutboxTargetKind.RELAY_GROUP_FANOUT }
        assertEquals(2, ob.size)
        val firstOb = ob.first { it.outboxId.contentEquals(sent1.msgId) }
        val outer = RelayEnvelope.decodeAndVerify(firstOb.outerEnvelopeBytes, 1000, { id -> if (id.contentEquals(aliceDev)) transportKey.publicKey else null })
        assertEquals(1L, outer.originSeq)
        // Sequence strictly increments per origin.
        val outer2 = RelayEnvelope.decodeAndVerify(
            ob.first { it.outboxId.contentEquals(sent2.msgId) }.outerEnvelopeBytes,
            nowUnixSec = 1000, transportPublicKeyFor = { transportKey.publicKey },
        )
        assertEquals(2L, outer2.originSeq)

        // FTS works and token-quoting neutralizes MATCH syntax operators.
        assertEquals(1, coord.searchText("Dinner").size)
        assertEquals(1, coord.searchText("Dinner at").size)
        assertEquals(0, coord.searchText("\" OR *").size)
        assertEquals(0, coord.searchText("nonexistent").size)
    }

    @Test
    fun receive_dedup_expiry_malformed_and_forged_sender_binding() {
        val coord = coordinator()
        val mlsBytes = ByteArray(200) { (it % 250).toByte() }
        scriptDecoded(mlsBytes, bobEnvelopeBytes(AppEnvelopeKind.TEXT, "Hi Alice".toByteArray(), msgByte = 7))
        val r1 = coord.receiveMlsBytes(groupId, convId, mlsBytes, bobDev)
        assertTrue("r1=$r1", r1 is MlsReceiveResult.Applied)
        assertEquals(1, (r1 as MlsReceiveResult.Applied).insertedMessageCount)
        assertEquals(1, coord.searchText("Hi").size)

        // Duplicate ciphertext skipped BEFORE OpenMLS stageProcessIncoming.
        val beforeCalls = processCalls
        assertEquals(MlsReceiveResult.DuplicateSkipped, coord.receiveMlsBytes(groupId, convId, mlsBytes, bobDev))
        assertEquals(beforeCalls, processCalls)

        // Expired message: ratchet committed, processed hash recorded, NOT visible.
        val expMls = ByteArray(200) { ((it + 50) % 250).toByte() }
        scriptDecoded(expMls, bobEnvelopeBytes(AppEnvelopeKind.TEXT, "expired".toByteArray(), msgByte = 8, expiry = 500))
        val r2 = coord.receiveMlsBytes(groupId, convId, expMls, bobDev, nowMs = 1_000)
        assertTrue(r2 is MlsReceiveResult.Applied && (r2 as MlsReceiveResult.Applied).insertedMessageCount == 0)
        assertTrue(committedTokens.isNotEmpty())
        assertEquals(0, coord.searchText("expired").size)

        // Malformed inner CBOR: ratchet committed, skipped visible.
        val malMls = ByteArray(200) { ((it + 77) % 250).toByte() }
        scriptDecoded(malMls, byteArrayOf(0x01, 0x02, 0x03))
        val r3 = coord.receiveMlsBytes(groupId, convId, malMls, bobDev)
        assertTrue("r3=$r3", r3 is MlsReceiveResult.Applied)
        assertEquals(0, (r3 as MlsReceiveResult.Applied).insertedMessageCount)

        // Forged inner senderDeviceId (claims Alice inside envelope but OpenMLS says Bob's leaf) -> policy reject + abortStaged.
        val forgedEnv = AppEnvelope(
            // Forged: envelope claims Alice while MLS leaf is Bob.
            msgId = ByteArray(16) { 99 }, conversationId = convId, senderDeviceId = aliceDev,
            senderMemberId = aliceMember, lamportClock = 20, replyToMsgId = null, expiresAtUnixMs = null,
            kind = AppEnvelopeKind.TEXT, bodyBytes = "forged".toByteArray(),
        )
        val forgedMls = ByteArray(200) { ((it + 123) % 250).toByte() }
        scriptDecoded(forgedMls, forgedEnv.encode(), senderLeafDev = bobDev)
        val commitBefore = committedTokens.size
        val r4 = coord.receiveMlsBytes(groupId, convId, forgedMls, bobDev)
        assertTrue("r4=$r4", r4 is MlsReceiveResult.PolicyRejected)
        assertEquals(commitBefore, committedTokens.size)
        assertTrue(abortedTokens.isNotEmpty())
        assertEquals(0, coord.searchText("forged").size)
    }

    @Test
    fun receipts_respect_direction_privacy_and_read_receipt_setting() {
        val coord = coordinator()
        val sent = coord.sendText(groupId, convId, "hello Bob")
        assertEquals(DeliveryState.QUEUED_LOCAL.wire, db.messagingDao().message(sent.msgId)!!.deliveryState)

        // Bob delivers receipt to Alice (receipt recipientDeviceId = Bob's device that acked).
        val receiptBytes = ReceiptBody(sent.msgId, convId, bobDev, ReceiptType.DELIVERED, 1_000_100).encode()
        val mls1 = ByteArray(200) { ((it + 3) % 250).toByte() }
        scriptDecoded(mls1, bobEnvelopeBytes(AppEnvelopeKind.RECEIPT, receiptBytes, msgByte = 21), senderLeafDev = bobDev)
        coord.receiveMlsBytes(groupId, convId, mls1, bobDev)
        assertEquals(DeliveryState.DELIVERED.wire, db.messagingDao().message(sent.msgId)!!.deliveryState)
        // Receipt control envelope is not inserted as a chat bubble.
        assertEquals(0, coord.searchText("receipt").size)

        // READ receipt advances to SEEN because read_receipts_enabled=1.
        val readBytes = ReceiptBody(sent.msgId, convId, bobDev, ReceiptType.READ, 1_000_200).encode()
        val mls2 = ByteArray(200) { ((it + 31) % 250).toByte() }
        scriptDecoded(mls2, bobEnvelopeBytes(AppEnvelopeKind.RECEIPT, readBytes, msgByte = 22), senderLeafDev = bobDev)
        coord.receiveMlsBytes(groupId, convId, mls2, bobDev)
        assertEquals(DeliveryState.SEEN.wire, db.messagingDao().message(sent.msgId)!!.deliveryState)

        // Receipt for unknown message ignored cleanly.
        val unknownReceipt = ReceiptBody(ByteArray(16) { 55 }, convId, bobDev, ReceiptType.READ, 1_000_300).encode()
        val mls3 = ByteArray(200) { ((it + 61) % 250).toByte() }
        scriptDecoded(mls3, bobEnvelopeBytes(AppEnvelopeKind.RECEIPT, unknownReceipt, msgByte = 23))
        assertTrue(coord.receiveMlsBytes(groupId, convId, mls3, bobDev) is MlsReceiveResult.Applied)
    }

    @Test
    fun tombstone_only_original_sender_and_expiry_sweep_removes_fts() {
        val coord = coordinator()
        val mls1 = ByteArray(200) { ((it + 9) % 250).toByte() }
        scriptDecoded(mls1, bobEnvelopeBytes(AppEnvelopeKind.TEXT, "secret message".toByteArray(), msgByte = 40, expiry = 1_050_000))
        assertEquals(1, (coord.receiveMlsBytes(groupId, convId, mls1, bobDev) as MlsReceiveResult.Applied).insertedMessageCount)
        val bobMsgId = ByteArray(16) { 40 }
        assertEquals(1, coord.searchText("secret").size)

        // Mallory/Cara attempts tombstone of Bob's message? Cara envelope with senderMemberId of Cara on Bob message:
        val badTombEnv = AppEnvelope(
            msgId = ByteArray(16) { 41 }, conversationId = convId, senderDeviceId = caraDev, senderMemberId = caraMember,
            lamportClock = 11, replyToMsgId = null, expiresAtUnixMs = null, kind = AppEnvelopeKind.DELETE_TOMBSTONE,
            bodyBytes = TombstoneBody(bobMsgId).encode(),
        )
        val mls2 = ByteArray(200) { ((it + 19) % 250).toByte() }
        scriptDecoded(mls2, badTombEnv.encode(), senderLeafDev = caraDev)
        coord.receiveMlsBytes(groupId, convId, mls2, caraDev)
        assertEquals(1, coord.searchText("secret").size) // not deleted by Cara

        // Expiry sweep purges content + FTS rows.
        assertEquals(1, coord.sweepExpiredMessages(nowMs = 1_060_000))
        assertEquals(0, coord.searchText("secret").size)
        val row = db.messagingDao().message(bobMsgId)!!
        assertNull(row.textBody)
        assertEquals(2, row.deletedMarker)
    }

    @Test
    fun staged_membership_commit_policy_enforced_and_outbox_dispatcher_monotonic() {
        val coord = coordinator()
        // Third member Cara injected into DIRECT(A,B) commit -> policy rejects E-3003 and aborts staged overlay.
        val commitMls = ByteArray(200) { ((it + 88) % 250).toByte() }
        scriptDecoded(commitMls, byteArrayOf(), commit = true, afterIds = listOf(aliceDev, bobDev, caraDev))
        val storageBefore = db.mlsDao().getGroupState(groupId)!!.storageVersion
        val res = coord.receiveMlsBytes(groupId, convId, commitMls, bobDev)
        assertTrue("expected policy reject got $res", res is MlsReceiveResult.PolicyRejected)
        assertEquals(ErrorCode.MLS_POLICY_REJECTED, (res as MlsReceiveResult.PolicyRejected).code)
        assertEquals(storageBefore, db.mlsDao().getGroupState(groupId)!!.storageVersion)

        // Outbox dispatcher monotonic flow on sent message.
        val sent = coord.sendText(groupId, convId, "outbox test")
        var behavior: OutboxSendOutcome = OutboxSendOutcome.RelayCacheConfirmed
        val dispatcher = coord.buildOutboxDispatcher({ behavior }, lifetimeDays = 14)
        val r1 = dispatcher.runDue(1_000_010)
        assertEquals(1, r1.relayCached)
        assertEquals(DeliveryState.CACHED_RELAY.wire, db.messagingDao().message(sent.msgId)!!.deliveryState)
        // Relay cache confirmation does NOT clear outbox row.
        assertNull(db.messagingDao().outboxById(sent.msgId)!!.ackedAtMs)

        // Delivery target ack clears outbox and marks DELIVERED.
        behavior = OutboxSendOutcome.TargetAcked
        dispatcher.runDue(1_000_020)
        assertNotNull(db.messagingDao().outboxById(sent.msgId)!!.ackedAtMs)
        assertEquals(DeliveryState.DELIVERED.wire, db.messagingDao().message(sent.msgId)!!.deliveryState)

        // Late relay confirmation does not regress DELIVERED.
        OutboxStateMachine.reduce(DeliveryState.DELIVERED, OutboxEvent.RelayCachedConfirmed).let {
            assertEquals(DeliveryState.DELIVERED, it.state)
        }
    }

    @Test
    fun add_devices_verifies_wrappers_commits_and_returns_welcome_artifact() {
        val coord = coordinator()
        val wrapper = com.svaka.messenger.roster.SignedKeyPackage.create(
            mlsKeyPackageTls = byteArrayOf(1, 2, 3, 4),
            keystoreDevicePubSec1 = bobPub,
            memberId = bobMember,
        ) { msg -> P256.signRaw(bobKp.private, msg) }
        val (committed, welcomes) = coord.addDevices(groupId, convId, listOf(wrapper))
        assertEquals(1, welcomes.size)
        assertEquals(ArtifactKind.WELCOME, welcomes.first().kind)
        assertTrue(welcomes.first().targetDeviceIds.first().contentEquals(bobDev))
        // COMMIT + WELCOME artifacts persisted to outbox by the commit transaction.
        val rows = db.messagingDao().dueOutbox(Long.MAX_VALUE, 50)
        assertTrue("expected welcome+commit outbox rows, got $rows", rows.isNotEmpty())
        assertEquals(2L, committed.meta.storageVersion)

        // Tampered wrapper (bad signature) is rejected before staging.
        val bad = com.svaka.messenger.roster.SignedKeyPackage(
            byteArrayOf(9), bobPub, bobDev, bobMember, ByteArray(64) { 1 },
        )
        runCatching { coord.addDevices(groupId, convId, listOf(bad)) }
            .also { assertTrue(it.isFailure) }
    }

    @Test
    fun join_from_welcome_commits_via_staged_outcome() {
        val coord = coordinator()
        // Real joiner DB has no group state yet; clear the fixture's pre-inserted row.
        db.openHelper.writableDatabase.execSQL("DELETE FROM group_states")
        val committed = coord.joinFromWelcome(byteArrayOf(5, 5, 5), convId)
        assertEquals(1L, committed.meta.storageVersion)
    }
}
