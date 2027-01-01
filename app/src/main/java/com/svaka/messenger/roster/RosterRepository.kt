package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.DeviceEntity
import com.svaka.messenger.data.db.FamilyMetaEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.OutboxEntity
import com.svaka.messenger.data.db.PushTargetEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import java.security.MessageDigest

/** Initial hardware device data needed to write a founding device row. */
data class InitialFounderDevice(
    val transportPubkey: ByteArray,
    val transportKeyCert: ByteArray,
    val securityLevel: Int,
    val bootState: Int,
    val crlCheckedAtMs: Long,
    val profileDelegation: ByteArray,
) {
    init {
        require(transportPubkey.size == 32) { "transport pubkey must be 32B Ed25519" }
        require(transportKeyCert.isNotEmpty()) { "transport cross-cert required" }
        require(securityLevel in 0..2) { "security level must be 0..2" }
        require(bootState in 0..4) { "boot state must be 0..4" }
        require(profileDelegation.isNotEmpty()) { "profile delegation bytes required" }
    }
}

/** Verified input for one atomic `TX_CommitEnrollment`. */
data class EnrollmentCommitInput(
    val inviteId: ByteArray,
    /** New or updated member row; null only when target member already exists and is unchanged. */
    val member: MemberEntity?,
    val device: DeviceEntity,
    val pushTarget: PushTargetEntity?,
    val auditEvent: SecurityAuditRecord,
    val verifiedAuthorizationsOutbox: List<OutboxEntity> = emptyList(),
) {
    init {
        require(inviteId.size == 16) { "inviteId must be 16B" }
        require(device.deviceId.size == 32) { "deviceId must be 32B" }
        require(P256.deviceId(device.keystorePubkeySec1).contentEquals(device.deviceId)) {
            "device.deviceId must equal SHA-256(keystorePubkeySec1)"
        }
    }
}

object RosterHash {
    /** Canonical hash of applied roster state (`family_meta.current_roster_hash`). */
    fun compute(rosterVersion: Long, members: List<MemberEntity>, devices: List<DeviceEntity>): ByteArray {
        val sortedMembers = members.sortedWith { a, b -> a.memberId.lexCompare(b.memberId) }
        val sortedDevices = devices.sortedWith { a, b -> a.deviceId.lexCompare(b.deviceId) }
        val cbor = CanonicalCbor.encode(
            CborMapBuilder()
                .put(1, rosterVersion)
                .put(
                    2,
                    CborValue.Arr(
                        sortedMembers.map { m ->
                            CborMapBuilder()
                                .put(1, m.memberId).put(2, m.role).put(3, m.status)
                                .put(4, m.displayName).build()
                        },
                    ),
                )
                .put(
                    3,
                    CborValue.Arr(
                        sortedDevices.map { d ->
                            CborMapBuilder()
                                .put(1, d.deviceId).put(2, d.memberId)
                                .put(3, d.keystorePubkeySec1).put(4, d.status).build()
                        },
                    ),
                )
                .build(),
        )
        return MessageDigest.getInstance("SHA-256").digest(cbor)
    }

    private fun ByteArray.lexCompare(other: ByteArray): Int {
        val n = minOf(size, other.size)
        for (i in 0 until n) {
            val a = this[i].toInt() and 0xff
            val b = other[i].toInt() and 0xff
            if (a != b) return a.compareTo(b)
        }
        return size.compareTo(other.size)
    }
}

/**
 * Room transaction boundary repository for roster/enrollment writes (§8.5):
 * all multi-table mutations run inside ONE blocking `database.runInTransaction` with
 * non-suspend DAOs and fail closed by throwing (which rolls back the whole SQL transaction).
 */
class RosterRepository(private val database: SvakaDatabase) {
    /** Initializes `family_meta` + founding admin member/device rows in one transaction (FF-01). */
    fun initializeGenesis(
        genesis: FamilyGenesis,
        devices: Map<String, InitialFounderDevice>,
        nowMs: Long,
        genesisAuditEvent: SecurityAuditRecord,
    ) {
        require(genesisAuditEvent.type == SecurityEventType.DEVICE_ADDED) { "genesis audit must be DEVICE_ADDED" }
        database.runInTransaction {
            val rosterDao = database.rosterDao()
            check(rosterDao.familyMeta() == null) { "family_meta already initialized; genesis is immutable" }
            val initialMembers = genesis.founders.map { f ->
                MemberEntity(
                    memberId = f.memberId.copyOf(),
                    role = MemberRole.FOUNDING_ADMIN.wire,
                    status = MemberStatus.ACTIVE.wire,
                    displayName = f.displayName,
                    avatarBlobId = null,
                    profileDelegation = devices[keyOf(f.deviceId)]?.profileDelegation
                        ?: throw IllegalArgumentException("missing device material for founder ${f.displayName}"),
                )
            }
            val deviceRows = genesis.founders.map { f ->
                val mat = devices[keyOf(f.deviceId)]
                    ?: throw IllegalArgumentException("missing device material for founder")
                DeviceEntity(
                    deviceId = f.deviceId.copyOf(),
                    memberId = f.memberId.copyOf(),
                    keystorePubkeySec1 = f.keystorePubSec1.copyOf(),
                    transportPubkey = mat.transportPubkey.copyOf(),
                    transportKeyCert = mat.transportKeyCert.copyOf(),
                    securityLevel = mat.securityLevel,
                    bootState = mat.bootState,
                    attestedAtMs = nowMs,
                    crlCheckedAtMs = mat.crlCheckedAtMs,
                    status = DeviceStatus.ACTIVE.wire,
                )
            }
            val headHash = RosterHash.compute(1L, initialMembers, deviceRows)
            rosterDao.insertFamilyMeta(
                FamilyMetaEntity(genesis.familyId.copyOf(), genesis.familyGenesisHash(), genesis.encode(), 1L, headHash),
            )
            for (m in initialMembers) rosterDao.upsertMember(m)
            for (d in deviceRows) rosterDao.upsertDevice(d)
            rosterDao.insertSecurityEvent(genesisAuditEvent.toEntity())
        }
    }

    /**
     * `TX_CommitEnrollment` (§8.5, UC-02 step 7): consumes nonce `ACTIVE → CONSUMED`, upserts member
     * (if new/updated), device, push target, inserts audit event and advances roster head in ONE TX.
     */
    fun commitVerifiedEnrollment(input: EnrollmentCommitInput, nowUnixSec: Long, nowMs: Long) {
        database.runInTransaction {
            val rosterDao = database.rosterDao()
            val inviteDao = database.inviteDao()
            val meta = rosterDao.familyMeta()
                ?: throw ProtocolException(ErrorCode.MLS_POLICY_REJECTED, "family not initialized")
            val invite = inviteDao.invite(input.inviteId)
                ?: throw ProtocolException(ErrorCode.INVITE_ALREADY_USED, "unknown invite id")

            val decision = InviteNonceMachine.consumeAt(InviteState.fromWire(invite.state), nowUnixSec, invite.expiryUnixSec)
            if (decision.state != InviteState.CONSUMED) {
                throw ProtocolException(decision.error ?: ErrorCode.INVITE_EXPIRED, "invite not consumable")
            }
            // Guarded single-row CAS in SQL ensures a single transition out of ACTIVE.
            val transitioned = inviteDao.transitionInvite(input.inviteId, InviteState.CONSUMED.wire, nowMs)
            if (transitioned != 1) {
                throw ProtocolException(ErrorCode.INVITE_ALREADY_USED, "concurrent nonce transition lost")
            }

            val targetId = invite.targetMemberId
            val mode = InviteMode.fromWire(invite.mode)
            val devMemberId = input.device.memberId
            if (mode == InviteMode.ADD_DEVICE_FOR_MEMBER) {
                if (targetId == null || !devMemberId.contentEquals(targetId)) {
                    throw ProtocolException(ErrorCode.TARGET_MEMBER_MISMATCH, "device memberId != invite target")
                }
                val existingMember = rosterDao.member(targetId)
                    ?: throw ProtocolException(ErrorCode.TARGET_MEMBER_MISMATCH, "target member missing")
                if (existingMember.status != MemberStatus.ACTIVE.wire) {
                    throw ProtocolException(ErrorCode.TARGET_MEMBER_MISMATCH, "target member removed")
                }
            } else {
                if (targetId != null) throw ProtocolException(ErrorCode.TARGET_MEMBER_MISMATCH, "NEW_MEMBER has target id")
                val newMember = input.member
                    ?: throw ProtocolException(ErrorCode.WIRE_MALFORMED, "new member row required")
                if (!newMember.memberId.contentEquals(devMemberId)) {
                    throw ProtocolException(ErrorCode.TARGET_MEMBER_MISMATCH, "new memberId != device.memberId")
                }
                if (newMember.role != invite.role) {
                    throw ProtocolException(ErrorCode.TARGET_MEMBER_MISMATCH, "member role does not match signed invite role")
                }
                if (newMember.status != MemberStatus.ACTIVE.wire) {
                    throw ProtocolException(ErrorCode.WIRE_MALFORMED, "enrolled member must start ACTIVE")
                }
            }

            val toInsertMember = input.member ?: rosterDao.member(devMemberId)
            if (toInsertMember != null) rosterDao.upsertMember(toInsertMember)
            rosterDao.upsertDevice(input.device)
            if (input.pushTarget != null) {
                if (!input.pushTarget.deviceId.contentEquals(input.device.deviceId)) {
                    throw ProtocolException(ErrorCode.WIRE_MALFORMED, "push target device mismatch")
                }
                if (input.pushTarget.p256dhPub.size != 65 || input.pushTarget.authSecret.size != 16) {
                    throw ProtocolException(ErrorCode.WIRE_MALFORMED, "push target subscription key sizes invalid")
                }
                rosterDao.upsertPushTarget(input.pushTarget)
            }
            for (row in input.verifiedAuthorizationsOutbox) database.mlsDao().insertOutboxIfAbsent(row)
            rosterDao.insertSecurityEvent(input.auditEvent.toEntity())

            val nextVersion = meta.rosterVersion + 1L
            val newHead = RosterHash.compute(nextVersion, rosterDao.members(), allDeviceRows(rosterDao))
            if (rosterDao.advanceRoster(meta.familyId, nextVersion, newHead) != 1) {
                throw IllegalStateException("family_meta advance failed")
            }
        }
    }

    /** `TX_RevokeDevice` (§8.5): device status REVOKED + push_targets delete + roster_version + security_events + optional outbox. */
    fun revokeDeviceTx(
        deviceId: ByteArray,
        auditEvent: SecurityAuditRecord,
        gossipOutbox: List<OutboxEntity> = emptyList(),
        nowMs: Long,
    ) {
        require(auditEvent.type == SecurityEventType.DEVICE_REVOKED || auditEvent.type == SecurityEventType.SELF_LEAVE) {
            "revoke audit must be DEVICE_REVOKED or SELF_LEAVE"
        }
        database.runInTransaction {
            val dao = database.rosterDao()
            val meta = dao.familyMeta() ?: throw IllegalStateException("family not initialized")
            val device = dao.device(deviceId) ?: throw IllegalArgumentException("unknown device")
            if (device.status != DeviceStatus.ACTIVE.wire) throw IllegalStateException("device is not active")
            val updated = dao.revokeDevice(deviceId, nowMs)
            if (updated != 1) throw IllegalStateException("device revoke CAS failed")
            dao.deletePushTarget(deviceId)
            for (row in gossipOutbox) database.mlsDao().insertOutboxIfAbsent(row)
            dao.insertSecurityEvent(auditEvent.toEntity())

            val nextVersion = meta.rosterVersion + 1L
            val newHead = RosterHash.compute(nextVersion, dao.members(), allDeviceRows(dao))
            if (dao.advanceRoster(meta.familyId, nextVersion, newHead) != 1) throw IllegalStateException("advanceRoster failed")
        }
    }

    /** Removes a person: marks member REMOVED and revokes ALL their devices (no secondary tablet left behind). */
    fun removeMemberTx(
        memberId: ByteArray,
        auditEvent: SecurityAuditRecord,
        gossipOutbox: List<OutboxEntity> = emptyList(),
        nowMs: Long,
    ) {
        database.runInTransaction {
            val dao = database.rosterDao()
            val meta = dao.familyMeta() ?: throw IllegalStateException("family not initialized")
            if (dao.markMemberRemoved(memberId, nowMs) != 1) throw IllegalStateException("member not active")
            for (dev in dao.allDevicesOfMember(memberId)) {
                if (dev.status == DeviceStatus.ACTIVE.wire) {
                    if (dao.revokeDevice(dev.deviceId, nowMs) != 1) throw IllegalStateException("device revoke failed")
                }
                dao.deletePushTarget(dev.deviceId)
            }
            for (row in gossipOutbox) database.mlsDao().insertOutboxIfAbsent(row)
            dao.insertSecurityEvent(auditEvent.toEntity())
            val nextVersion = meta.rosterVersion + 1L
            val newHead = RosterHash.compute(nextVersion, dao.members(), allDeviceRows(dao))
            if (dao.advanceRoster(meta.familyId, nextVersion, newHead) != 1) throw IllegalStateException("advanceRoster failed")
        }
    }

    /** Signed role change (`PROMOTE_CO_ADMIN` / `DEMOTE_CO_ADMIN`) advancing roster head atomically. */
    fun setMemberRoleTx(memberId: ByteArray, newRole: MemberRole, auditEvent: SecurityAuditRecord) {
        database.runInTransaction {
            val dao = database.rosterDao()
            val meta = dao.familyMeta() ?: throw IllegalStateException("family not initialized")
            val member = dao.member(memberId) ?: throw IllegalArgumentException("unknown member")
            require(member.status == MemberStatus.ACTIVE.wire) { "cannot change role of removed member" }
            dao.setMemberRole(memberId, newRole.wire)
            dao.insertSecurityEvent(auditEvent.toEntity())
            val nextVersion = meta.rosterVersion + 1L
            val newHead = RosterHash.compute(nextVersion, dao.members(), allDeviceRows(dao))
            if (dao.advanceRoster(meta.familyId, nextVersion, newHead) != 1) throw IllegalStateException("advanceRoster failed")
        }
    }

    private fun allDeviceRows(dao: com.svaka.messenger.data.db.RosterDao): List<DeviceEntity> {
        // Active + revoked devices must all be represented deterministically; union without duplicates.
        val merged = LinkedHashMap<String, DeviceEntity>()
        for (d in dao.allActiveDevices()) merged[keyOf(d.deviceId)] = d
        for (m in dao.members()) {
            for (d in dao.allDevicesOfMember(m.memberId)) merged[keyOf(d.deviceId)] = d
        }
        return merged.values.toList()
    }

    companion object {
        fun keyOf(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}
