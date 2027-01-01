package com.svaka.messenger.roster

import android.database.sqlite.SQLiteConstraintException
import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.InviteNonceEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.PushTargetEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.KeyPair

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RosterRepositoryTest {
    private lateinit var db: SvakaDatabase
    private lateinit var repo: RosterRepository

    private val adminKp: KeyPair = P256.generateKeyPair()
    private val adminPub = P256.encode(adminKp.public).uncompressed
    private val adminDevId = P256.deviceId(adminPub)
    private val adminMemberId = ByteArray(16) { 1 }

    private class Joiner {
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public).uncompressed
        val devId = P256.deviceId(pub)
        val memberId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
    }

    private lateinit var genesis: FamilyGenesis
    private val nowMs = 1_000_000L
    private val nowSec = nowMs / 1000L

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        repo = RosterRepository(db)
        val founder = Founder(adminDevId, adminMemberId, adminPub, "Founder")
        genesis = FamilyGenesis.sign(
            GenesisBody(
                familyId = ByteArray(16) { 7 }, createdAtMs = nowMs - 1000, protocolVersion = 1,
                familyLabel = "RepoFam", founders = listOf(founder), policy = FamilyPolicy(1, 1, listOf(adminDevId)),
                recoveryAuthorityPubSec1 = null,
            ),
        ) { _, m -> P256.signRaw(adminKp.private, m) }

        val audit = makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, adminMemberId, 0x0a)
        repo.initializeGenesis(
            genesis,
            mapOf(
                RosterRepository.keyOf(adminDevId) to InitialFounderDevice(
                    transportPubkey = ByteArray(32) { 3 }, transportKeyCert = byteArrayOf(4, 5),
                    securityLevel = 2, bootState = 0, crlCheckedAtMs = nowMs, profileDelegation = byteArrayOf(9),
                ),
            ),
            nowMs = nowMs,
            genesisAuditEvent = audit,
        )
    }

    @After
    fun tearDown() = db.close()

    private fun insertInvite(invite: QrInvite) {
        db.inviteDao().insertInvite(
            InviteNonceEntity(
                inviteId = invite.inviteId, state = InviteState.ACTIVE.wire, mode = invite.mode.wire,
                targetMemberId = invite.targetMemberId, role = invite.role.wire, expiryUnixSec = invite.expiryUnixSec,
                secretEnc = ByteArray(32) { 1 }, bootstrapPrivKeyPkcs8Enc = ByteArray(32) { 2 },
                createdAtMs = nowMs,
            ),
        )
    }

    private fun makeInvite(
        mode: InviteMode,
        role: MemberRole,
        targetMember: ByteArray?,
        idByte: Int,
        issuedAt: Long = nowSec - 10,
        expiry: Long = nowSec + 290,
    ): QrInvite = QrInvite.create(
        mode = mode, familyGenesisHash = genesis.familyGenesisHash(), inviteId = ByteArray(16) { idByte.toByte() },
        inviteSecret = ByteArray(32) { idByte.toByte() }, targetMemberId = targetMember, role = role,
        adminDeviceId = adminDevId, adminPublicKeySec1 = P256.encode(adminKp.public).compressed,
        bootstrapTlsPubKeySec1 = P256.encode(adminKp.public).compressed,
        bootstrapHostHint = null, bootstrapPort = 34567, issuedAtUnixSec = issuedAt, expiryUnixSec = expiry,
    ) { msg -> P256.signRaw(adminKp.private, msg) }

    private fun deviceRow(j: Joiner) = DeviceEntity(
        deviceId = j.devId, memberId = j.memberId, keystorePubkeySec1 = j.pub, transportPubkey = ByteArray(32) { 6 },
        transportKeyCert = byteArrayOf(7, 8), securityLevel = 1, bootState = 0,
        attestedAtMs = nowMs, crlCheckedAtMs = nowMs, status = 1,
    )

    private fun pushRow(j: Joiner) =
        PushTargetEntity(j.devId, "https://push.example.test/up", ByteArray(65) { 9 }, ByteArray(16) { 10 }, null, nowMs)

    private fun makeAudit(type: SecurityEventType, actor: ByteArray, subject: ByteArray, idByte: Int) =
        SecurityAuditRecord.create(ByteArray(16) { idByte.toByte() }, nowMs, type, actor, subject) { m ->
            P256.signRaw(adminKp.private, m)
        }

    @Test
    fun genesis_init_is_singleton_and_commit_enrollment_consumes_nonce_atomically() {
        try {
            repo.initializeGenesis(
                genesis, emptyMap(), nowMs,
                makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, adminMemberId, 99),
            )
            fail("second genesis init accepted")
        } catch (_: IllegalStateException) {
        }
        assertEquals(1L, db.rosterDao().familyMeta()!!.rosterVersion)

        val j = Joiner()
        val invite = makeInvite(InviteMode.NEW_MEMBER, MemberRole.CO_ADMIN, null, 11)
        insertInvite(invite)
        val input = EnrollmentCommitInput(
            inviteId = invite.inviteId,
            member = MemberEntity(j.memberId, invite.role.wire, 1, "New CoAdmin", null, byteArrayOf(12)),
            device = deviceRow(j), pushTarget = pushRow(j),
            auditEvent = makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, j.devId, 21),
        )
        repo.commitVerifiedEnrollment(input, nowSec + 30, nowMs + 1000)
        assertEquals(InviteState.CONSUMED.wire, db.inviteDao().invite(invite.inviteId)!!.state)
        assertEquals(MemberRole.CO_ADMIN.wire, db.rosterDao().member(j.memberId)!!.role)
        assertNotNull(db.rosterDao().pushTarget(j.devId))
        assertEquals(2L, db.rosterDao().familyMeta()!!.rosterVersion)

        try {
            repo.commitVerifiedEnrollment(input, nowSec + 40, nowMs + 2000)
            fail("replay accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.INVITE_ALREADY_USED, e.error)
        }
    }

    @Test
    fun enrollment_failures_roll_back_and_leave_nonce_active() {
        val j = Joiner()
        val expiredInvite = makeInvite(InviteMode.NEW_MEMBER, MemberRole.MEMBER, null, 12)
        insertInvite(expiredInvite)
        val input = EnrollmentCommitInput(
            expiredInvite.inviteId,
            MemberEntity(j.memberId, MemberRole.MEMBER.wire, 1, "J", null, byteArrayOf(1)),
            deviceRow(j), pushRow(j), makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, j.devId, 31),
        )
        try {
            repo.commitVerifiedEnrollment(input, expiredInvite.expiryUnixSec + 61, nowMs)
            fail("expired invite committed")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.INVITE_EXPIRED, e.error)
        }
        assertEquals(InviteState.ACTIVE.wire, db.inviteDao().invite(expiredInvite.inviteId)!!.state)
        assertNull(db.rosterDao().member(j.memberId))
        assertNull(db.rosterDao().pushTarget(j.devId))

        val j2 = Joiner()
        val addDev = makeInvite(InviteMode.ADD_DEVICE_FOR_MEMBER, MemberRole.MEMBER, adminMemberId, 13)
        insertInvite(addDev)
        try {
            repo.commitVerifiedEnrollment(
                EnrollmentCommitInput(
                    addDev.inviteId, null, deviceRow(j2), pushRow(j2),
                    makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, j2.devId, 32),
                ),
                nowSec, nowMs,
            )
            fail("target mismatch committed")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.TARGET_MEMBER_MISMATCH, e.error)
        }
        assertEquals(InviteState.ACTIVE.wire, db.inviteDao().invite(addDev.inviteId)!!.state)
        assertNull(db.rosterDao().device(j2.devId))
    }

    @Test
    fun mid_transaction_sql_fault_rolls_back_every_table() {
        val a = Joiner()
        val b = Joiner()
        val invA = makeInvite(InviteMode.NEW_MEMBER, MemberRole.MEMBER, null, 61)
        val invB = makeInvite(InviteMode.NEW_MEMBER, MemberRole.MEMBER, null, 62)
        insertInvite(invA)
        insertInvite(invB)
        val dupAudit = makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, a.devId, 77)
        repo.commitVerifiedEnrollment(
            EnrollmentCommitInput(
                invA.inviteId, MemberEntity(a.memberId, 1, 1, "A", null, byteArrayOf(1)), deviceRow(a), null, dupAudit,
            ),
            nowSec, nowMs,
        )
        val versionAfterA = db.rosterDao().familyMeta()!!.rosterVersion
        try {
            repo.commitVerifiedEnrollment(
                EnrollmentCommitInput(
                    invB.inviteId, MemberEntity(b.memberId, 1, 1, "B", null, byteArrayOf(1)), deviceRow(b), pushRow(b), dupAudit,
                ),
                nowSec, nowMs,
            )
            fail("duplicate audit PK did not fail")
        } catch (_: SQLiteConstraintException) {
        }
        assertEquals(InviteState.ACTIVE.wire, db.inviteDao().invite(invB.inviteId)!!.state)
        assertNull(db.rosterDao().member(b.memberId))
        assertNull(db.rosterDao().device(b.devId))
        assertNull(db.rosterDao().pushTarget(b.devId))
        assertEquals(versionAfterA, db.rosterDao().familyMeta()!!.rosterVersion)
    }

    @Test
    fun revoke_device_and_remove_member_and_role_change_transactions() {
        val j = Joiner()
        val dev1 = deviceRow(j)
        val kp2 = P256.generateKeyPair()
        val pub2 = P256.encode(kp2.public).uncompressed
        val dev2 = dev1.copy(deviceId = P256.deviceId(pub2), keystorePubkeySec1 = pub2)

        val inv1 = makeInvite(InviteMode.NEW_MEMBER, MemberRole.MEMBER, null, 71)
        insertInvite(inv1)
        repo.commitVerifiedEnrollment(
            EnrollmentCommitInput(
                inv1.inviteId, MemberEntity(j.memberId, 1, 1, "J", null, byteArrayOf(1)), dev1,
                PushTargetEntity(dev1.deviceId, "https://up1", ByteArray(65) { 1 }, ByteArray(16) { 1 }, null, nowMs),
                makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, dev1.deviceId, 71),
            ),
            nowSec, nowMs,
        )
        val inv2 = makeInvite(InviteMode.ADD_DEVICE_FOR_MEMBER, MemberRole.MEMBER, j.memberId, 72)
        insertInvite(inv2)
        repo.commitVerifiedEnrollment(
            EnrollmentCommitInput(
                inv2.inviteId, null, dev2,
                PushTargetEntity(dev2.deviceId, "https://up2", ByteArray(65) { 1 }, ByteArray(16) { 1 }, null, nowMs),
                makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, dev2.deviceId, 72),
            ),
            nowSec, nowMs,
        )

        repo.revokeDeviceTx(
            dev1.deviceId, makeAudit(SecurityEventType.DEVICE_REVOKED, adminDevId, dev1.deviceId, 73), nowMs = nowMs + 1,
        )
        assertEquals(2, db.rosterDao().device(dev1.deviceId)!!.status)
        assertNull(db.rosterDao().pushTarget(dev1.deviceId))
        assertEquals(1, db.rosterDao().device(dev2.deviceId)!!.status)
        assertNotNull(db.rosterDao().pushTarget(dev2.deviceId))

        repo.removeMemberTx(
            j.memberId, makeAudit(SecurityEventType.MEMBER_REMOVED, adminDevId, j.memberId, 74), nowMs = nowMs + 2,
        )
        assertEquals(2, db.rosterDao().member(j.memberId)!!.status)
        assertEquals(2, db.rosterDao().device(dev2.deviceId)!!.status)
        assertNull(db.rosterDao().pushTarget(dev2.deviceId))
        assertEquals(MemberRole.FOUNDING_ADMIN.wire, db.rosterDao().member(adminMemberId)!!.role)

        val c = Joiner()
        val invC = makeInvite(InviteMode.NEW_MEMBER, MemberRole.MEMBER, null, 81)
        insertInvite(invC)
        repo.commitVerifiedEnrollment(
            EnrollmentCommitInput(
                invC.inviteId, MemberEntity(c.memberId, 1, 1, "C", null, byteArrayOf(1)), deviceRow(c), null,
                makeAudit(SecurityEventType.DEVICE_ADDED, adminDevId, c.devId, 81),
            ),
            nowSec, nowMs,
        )
        val vBefore = db.rosterDao().familyMeta()!!.rosterVersion
        repo.setMemberRoleTx(c.memberId, MemberRole.CO_ADMIN, makeAudit(SecurityEventType.ADMIN_PROMOTED, adminDevId, c.memberId, 82))
        assertEquals(MemberRole.CO_ADMIN.wire, db.rosterDao().member(c.memberId)!!.role)
        assertEquals(vBefore + 1, db.rosterDao().familyMeta()!!.rosterVersion)
        assertTrue(db.rosterDao().familyMeta()!!.currentRosterHash.size == 32)
    }
}
