package com.svaka.messenger.data.db

import android.database.sqlite.SQLiteConstraintException
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SvakaSchemaV1Test {
    private lateinit var db: SvakaDatabase

    private val convId = ByteArray(16) { 1 }
    private val memberA = ByteArray(16) { 2 }
    private val memberB = ByteArray(16) { 3 }
    private val deviceId = ByteArray(32) { 4 }
    private val msgId = ByteArray(16) { 5 }

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun conversation(id: ByteArray = convId, kind: Int = 2) = ConversationEntity(
        conversationId = id,
        kind = kind,
        memberA = if (kind == 2) memberA else null,
        memberB = if (kind == 2) memberB else null,
        selfSyncOwner = if (kind == 3) memberA else null,
        familyGroup = if (kind == 1) 0 else 0,
        groupDescriptor = byteArrayOf(1),
    )

    @Test
    fun conversations_enforce_kind_uniqueness_and_partial_family_index() {
        db.mlsDao().insertConversation(conversation())
        // Same direct pair (even in reverse column order is not normalized here; domain layer sorts).
        assertThrows(SQLiteConstraintException::class.java) {
            db.runInTransaction { db.mlsDao().insertConversation(conversation(ByteArray(16) { 9 })) }
        }
        val family = conversation(ByteArray(16) { 10 }, kind = 1).copy(familyGroup = 1)
        db.mlsDao().insertConversation(family)
        assertThrows(SQLiteConstraintException::class.java) {
            db.runInTransaction {
                db.mlsDao().insertConversation(conversation(ByteArray(16) { 11 }, kind = 1).copy(familyGroup = 1))
            }
        }
        val selfSync = conversation(ByteArray(16) { 12 }, kind = 3)
        db.mlsDao().insertConversation(selfSync)
        assertThrows(SQLiteConstraintException::class.java) {
            db.runInTransaction { db.mlsDao().insertConversation(conversation(ByteArray(16) { 13 }, kind = 3)) }
        }
        // Non-family rows with family_group = 0 do not collide on the partial index.
        db.mlsDao().insertConversation(
            conversation(
                ByteArray(16) {
                    14
                },
                kind = 2
            ).copy(memberA = ByteArray(16) { 20 }, memberB = ByteArray(16) { 21 })
        )
    }

    @Test
    fun roster_devices_push_and_invites_roundtrip_and_cascade() {
        val roster = db.rosterDao()
        val member = MemberEntity(ByteArray(16) { 1 }, 3, 1, "Аня", null, byteArrayOf(7))
        roster.upsertMember(member)
        assertEquals("Аня", roster.member(member.memberId)!!.displayName)

        val device = DeviceEntity(
            deviceId = deviceId,
            memberId = member.memberId,
            keystorePubkeySec1 = ByteArray(65) { 1 },
            transportPubkey = ByteArray(32) { 2 },
            transportKeyCert = ByteArray(64) { 3 },
            securityLevel = 2,
            bootState = 0,
            attestedAtMs = 100,
            crlCheckedAtMs = 100,
            status = 1,
        )
        roster.upsertDevice(device)
        assertEquals(1, roster.activeDevices(member.memberId).size)
        roster.upsertPushTarget(
            PushTargetEntity(deviceId, "https://ntfy.example/up123", ByteArray(65) { 4 }, ByteArray(16) { 5 }, null, 200),
        )
        assertEquals("https://ntfy.example/up123", roster.pushTarget(deviceId)!!.endpointUrl)
        roster.revokeDevice(deviceId, 300)
        assertEquals(2, roster.device(deviceId)!!.status)
        assertEquals(0, roster.activeDevices(member.memberId).size)

        val invite = InviteNonceEntity(
            inviteId = ByteArray(16) { 11 },
            state = 1,
            mode = 1,
            targetMemberId = null,
            role = 1,
            expiryUnixSec = 2_000_000_000,
            secretEnc = ByteArray(32) { 6 },
            bootstrapPrivKeyPkcs8Enc = ByteArray(32) { 7 },
            createdAtMs = 500,
        )
        db.inviteDao().insertInvite(invite)
        assertEquals(1, db.inviteDao().bindInviteJoiner(invite.inviteId, ByteArray(65) { 8 }))
        assertEquals(1, db.inviteDao().transitionInvite(invite.inviteId, 2, 600))
        assertEquals(0, db.inviteDao().transitionInvite(invite.inviteId, 3, 700))
        assertEquals(2, db.inviteDao().invite(invite.inviteId)!!.state)
    }

    @Test
    fun messages_fts_receipts_and_purge_work_together() {
        db.mlsDao().insertConversation(conversation())
        val dao = db.messagingDao()
        dao.insertMessage(
            MessageEntity(
                msgId = msgId,
                conversationId = convId,
                senderDeviceId = deviceId,
                senderMemberId = memberA,
                lamport = 1,
                localReceivedAtMs = 1000,
                kind = 1,
                textBody = "family dinner at seven",
                deliveryState = 2,
                isOutgoing = 1,
            ),
        )
        dao.insertFts(msgId.joinToString("") { "%02x".format(it) }, "family dinner at seven")
        assertEquals(1, dao.searchFtsCount("dinner"))
        assertEquals(listOf(msgId.joinToString("") { "%02x".format(it) }), dao.searchFts("dinner", 10))

        dao.insertReceiptIfAbsent(MessageReceiptEntity(msgId, deviceId, memberB, 1, 2000))
        assertEquals(1, dao.receipts(msgId).size)
        // IGNORE keeps the first receipt per (msg_id, device, type); duplicates are no-ops.
        dao.insertReceiptIfAbsent(MessageReceiptEntity(msgId, deviceId, memberB, 1, 2001))
        assertEquals(1, dao.receipts(msgId).size)
        dao.insertReceiptIfAbsent(MessageReceiptEntity(msgId, deviceId, memberB, 2, 2001))
        assertEquals(2, dao.receipts(msgId).size)
        // Foreign key on message_receipts.msg_id rejects orphan receipts.
        assertThrows(SQLiteConstraintException::class.java) {
            db.runInTransaction { db.messagingDao().insertReceiptIfAbsent(MessageReceiptEntity(ByteArray(16) { 99 }, deviceId, memberB, 1, 2003)) }
        }

        db.runInTransaction {
            dao.deleteFts(msgId.joinToString("") { "%02x".format(it) })
            dao.purgeMessageContent(msgId, 5, 1)
        }
        assertEquals(0, dao.searchFtsCount("dinner"))
        val purged = dao.message(msgId)!!
        assertNull(purged.textBody)
        assertNull(purged.payloadCbor)
        assertEquals(1, purged.deletedMarker)
        assertEquals(5, purged.deliveryState)
    }

    @Test
    fun outbox_relay_counters_and_expiry_queries() {
        val dao = db.messagingDao()
        db.mlsDao().insertConversation(conversation())
        val env = RelayEnvelopeEntity(
            envelopeHash = ByteArray(32) { 1 },
            groupTag = ByteArray(16) { 2 },
            originDeviceId = deviceId,
            originSeq = 1,
            expiryUnixSec = 100,
            cachedAtMs = 10,
            outerWireBytes = byteArrayOf(1, 2, 3),
            isRelayCopy = 1,
        )
        dao.upsertRelayEnvelope(env)
        assertEquals(1, dao.activeRelayCache(99).size)
        assertEquals(0, dao.activeRelayCache(100).size)
        assertEquals(1, dao.gcRelayCache(100))

        dao.upsertSendCounter(LocalSendCounterEntity(ByteArray(16) { 3 }, ByteArray(32) { 4 }, 5, 1, null))
        assertEquals(5L, dao.activeSendCounter(ByteArray(32) { 4 })!!.lastOriginSeq)
        assertEquals(1, dao.retireSendCounter(ByteArray(16) { 3 }, 2))
        assertNull(dao.activeSendCounter(ByteArray(32) { 4 }))
        // Retirement closed the old tag; allocating a new tag replaces the single-row counter only via insert.
        assertTrue(dao.sendCounter(ByteArray(16) { 3 })!!.validUntilEpoch == 2L)
        assertEquals(6L, dao.sendCounter(ByteArray(16) { 3 })!!.lastOriginSeq + 1)

        dao.upsertOriginFloor(OriginSeqFloorEntity(ByteArray(16) { 3 }, deviceId, 1, 5))
        assertEquals(1, dao.raiseOriginFloor(ByteArray(16) { 3 }, deviceId, 4, 6))
        assertEquals(4L, dao.originFloor(ByteArray(16) { 3 }, deviceId)!!.firstAvailableSeq)
    }

    @Test
    fun vault_blob_reference_counting_dek_and_manifest_lifecycle() {
        val vault = db.vaultDao()
        val blobId = "00000000-0000-4000-8000-000000000001"
        vault.insertBlob(BlobEntity(blobId, ByteArray(32) { 1 }, 1234, 100))
        assertEquals(0, vault.referenceCount(blobId))
        vault.insertBlobReferenceIfAbsent(BlobReferenceEntity(1, msgId, blobId, 110))
        vault.insertBlobReferenceIfAbsent(BlobReferenceEntity(2, ByteArray(16) { 9 }, blobId, 120))
        assertEquals(2, vault.referenceCount(blobId))
        assertEquals(2, vault.blobReferences(blobId).size)
        assertEquals(1, vault.deleteBlobReference(1, msgId, blobId))
        assertEquals(1, vault.referenceCount(blobId))
        assertEquals(0, vault.unreferencedBlobsOlderThan(1000).size)
        vault.deleteBlobReference(2, ByteArray(16) { 9 }, blobId)
        assertEquals(1, vault.unreferencedBlobsOlderThan(101).size)

        vault.upsertPartialBlob(PartialBlobEntity(blobId, ByteArray(32) { 2 }, 1000, "tmp-uuid", 50))
        vault.insertPartialInterval(PartialBlobIntervalEntity(blobId, 0, 100))
        vault.insertPartialInterval(PartialBlobIntervalEntity(blobId, 200, 500))
        assertEquals(2, vault.partialIntervals(blobId).size)
        vault.deletePartialBlob(blobId)
        assertNull(vault.partialBlob(blobId))
        assertEquals(0, vault.partialIntervals(blobId).size)

        val versionId = ByteArray(16) { 30 }
        val manifest = VaultManifestEntity(
            fileVersionId = versionId,
            fileId = ByteArray(16) { 31 },
            scopeType = 2,
            scopeOwnerMemberId = memberA,
            parentVersionHash = null,
            folderPath = "/Documents",
            filename = "Passport.pdf",
            mimeType = "application/pdf",
            plainSizeBytes = 1000,
            cipherSizeBytes = 1234,
            cipherSha256 = ByteArray(32) { 1 },
            blobId = blobId,
            writerDeviceId = deviceId,
            createdAtMs = 200,
            manifestCbor = byteArrayOf(1),
            manifestHash = ByteArray(32) { 33 },
        )
        vault.insertManifest(manifest)
        assertEquals(1, vault.activeManifests(2, memberA).size)
        assertEquals(0, vault.activeManifests(2, memberB).size)
        assertEquals(versionId.toList(), vault.manifestVersions(manifest.fileId)[0].fileVersionId.toList())
        vault.tombstoneManifest(versionId, 300)
        assertEquals(1, vault.purgeableManifests(300).size)
        vault.deleteManifest(versionId)
        assertNull(vault.manifest(versionId))
        vault.upsertSealedDek(SealedDekEnvelopeEntity(blobId, byteArrayOf(9), byteArrayOf(8), 400))
        assertNotNull(vault.sealedDek(blobId))
        vault.deleteSealedDek(blobId)
        assertNull(vault.sealedDek(blobId))
    }

    @Test
    fun key_package_pool_and_sequencer_grants() {
        val dao = db.keyPackageDao()
        val batch = (0 until 3).map { i ->
            AvailableKeyPackageEntity(
                keyPackageHash = ByteArray(32) { i.toByte() },
                targetDeviceId = deviceId,
                memberId = memberA,
                wrapperBytes = byteArrayOf(1),
                expiresAtSec = if (i == 0) 50 else 500,
                batchId = ByteArray(16) { 1 },
            )
        }
        dao.insertKeyPackagesIgnored(batch)
        assertEquals(2, dao.availableForDevice(deviceId, 100).size)
        assertEquals(2, dao.availableCountForDevice(deviceId, 100))
        assertEquals(1, dao.deleteExpired(100))
        assertEquals(1, dao.deleteAvailable(ByteArray(32) { 1 }))
        assertEquals(1, dao.availableCountForDevice(deviceId, 100))
        assertEquals(1, dao.deleteAvailable(ByteArray(32) { 2 }))
        assertEquals(0, dao.availableCountForDevice(deviceId, 100))
        dao.logIssued(IssuedKeyPackageLogEntity(ByteArray(32) { 7 }, null, 10))
        assertEquals(1, dao.markIssuedUsed(ByteArray(32) { 7 }, ByteArray(32) { 8 }))
        dao.upsertSequencerGrant(SequencerGrantEntity(ByteArray(32) { 4 }, 2, byteArrayOf(1), byteArrayOf(2)))
        assertEquals(2L, dao.latestSequencerGrant(ByteArray(32) { 4 })!!.term)
    }

    @Test
    fun safety_events_and_call_history() {
        val dao = db.safetyDao()
        dao.upsertSafetyVerification(SafetyVerificationEntity(memberA, ByteArray(32) { 1 }, 10))
        assertNotNull(dao.safetyVerification(memberA, ByteArray(32) { 1 }))
        dao.upsertSafetyVerification(SafetyVerificationEntity(memberA, ByteArray(32) { 2 }, 20))
        assertEquals(1, dao.pruneStaleSafetyVerifications(memberA, ByteArray(32) { 2 }))
        assertNull(dao.safetyVerification(memberA, ByteArray(32) { 1 }))

        dao.insertSecurityEvent(SecurityEventEntity(ByteArray(16) { 1 }, 100, 1, deviceId, null, byteArrayOf(1)))
        assertEquals(1, dao.unacknowledgedSecurityEventCount())
        assertEquals(1, dao.acknowledgeSecurityEvent(ByteArray(16) { 1 }, 200))
        assertEquals(0, dao.unacknowledgedSecurityEventCount())
        assertEquals(0, dao.acknowledgeSecurityEvent(ByteArray(16) { 1 }, 300))

        dao.upsertCallHistory(CallHistoryEntity(ByteArray(16) { 2 }, memberB, 2, 1, 500, 60_000, 0))
        assertEquals(60_000L, dao.recentCalls(5).first().durationMs)
    }
}
