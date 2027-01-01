package com.svaka.messenger.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Upsert

@Dao
interface RosterDao {
    @Query("SELECT * FROM family_meta LIMIT 1")
    fun familyMeta(): FamilyMetaEntity?

    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertFamilyMeta(meta: FamilyMetaEntity)

    @Query("UPDATE family_meta SET roster_version = :version, current_roster_hash = :hash WHERE family_id = :familyId")
    fun advanceRoster(familyId: ByteArray, version: Long, hash: ByteArray): Int

    @Upsert
    fun upsertMember(member: MemberEntity)

    @Query("SELECT * FROM members WHERE member_id = :memberId")
    fun member(memberId: ByteArray): MemberEntity?

    @Query("SELECT * FROM members ORDER BY display_name COLLATE NOCASE, member_id")
    fun members(): List<MemberEntity>

    @Upsert
    fun upsertDevice(device: DeviceEntity)

    @Query("SELECT * FROM devices WHERE device_id = :deviceId")
    fun device(deviceId: ByteArray): DeviceEntity?

    @Query("SELECT * FROM devices WHERE member_id = :memberId AND status = 1 ORDER BY attested_at_ms ASC")
    fun activeDevices(memberId: ByteArray): List<DeviceEntity>

    @Query("SELECT * FROM devices WHERE status = 1 ORDER BY member_id, attested_at_ms")
    fun allActiveDevices(): List<DeviceEntity>

    @Query("UPDATE devices SET status = 2, revoked_at_ms = :atMs WHERE device_id = :deviceId")
    fun revokeDevice(deviceId: ByteArray, atMs: Long): Int

    @Query("UPDATE devices SET last_contact_ms = :atMs WHERE device_id = :deviceId")
    fun touchDevice(deviceId: ByteArray, atMs: Long): Int

    @Query("UPDATE devices SET boot_state = :bootState, crl_checked_at_ms = :atMs WHERE device_id = :deviceId")
    fun updateBootAndCrl(deviceId: ByteArray, bootState: Int, atMs: Long): Int

    @Query("UPDATE members SET avatar_blob_id = :blobId WHERE member_id = :memberId")
    fun setMemberAvatar(memberId: ByteArray, blobId: String?): Int

    @Upsert
    fun upsertPushTarget(target: PushTargetEntity)

    @Query("UPDATE members SET status = 2, removed_at_ms = :atMs WHERE member_id = :memberId AND status = 1")
    fun markMemberRemoved(memberId: ByteArray, atMs: Long): Int

    @Query("UPDATE members SET role = :role WHERE member_id = :memberId")
    fun setMemberRole(memberId: ByteArray, role: Int): Int

    @Query("SELECT * FROM devices WHERE member_id = :memberId")
    fun allDevicesOfMember(memberId: ByteArray): List<DeviceEntity>

    @Query("SELECT * FROM push_targets WHERE device_id = :deviceId")
    fun pushTarget(deviceId: ByteArray): PushTargetEntity?

    @Query("DELETE FROM push_targets WHERE device_id = :deviceId")
    fun deletePushTarget(deviceId: ByteArray): Int

    @Upsert
    fun upsertSafetyVerification(row: SafetyVerificationEntity)

    @Query("SELECT * FROM safety_verifications WHERE member_id = :memberId")
    fun safetyVerifications(memberId: ByteArray): List<SafetyVerificationEntity>

    @Query("DELETE FROM safety_verifications WHERE member_id = :memberId")
    fun clearSafetyVerifications(memberId: ByteArray): Int

    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertSecurityEvent(event: SecurityEventEntity): Long

    @Query("SELECT * FROM security_events WHERE acknowledged_at_ms IS NULL ORDER BY occurred_at_ms ASC")
    fun unacknowledgedSecurityEvents(): List<SecurityEventEntity>

    @Query("SELECT * FROM security_events ORDER BY occurred_at_ms DESC LIMIT :limit")
    fun recentSecurityEvents(limit: Int): List<SecurityEventEntity>

    @Query("UPDATE security_events SET acknowledged_at_ms = :atMs WHERE event_id = :eventId AND acknowledged_at_ms IS NULL")
    fun acknowledgeSecurityEvent(eventId: ByteArray, atMs: Long): Int
}

@Dao
interface InviteDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertInvite(invite: InviteNonceEntity)

    @Query("SELECT * FROM invite_nonces WHERE invite_id = :inviteId")
    fun invite(inviteId: ByteArray): InviteNonceEntity?

    @Query("SELECT * FROM invite_nonces WHERE state = 1 ORDER BY created_at_ms ASC")
    fun activeInvites(): List<InviteNonceEntity>

    @Query("UPDATE invite_nonces SET state = :state, terminal_at_ms = :atMs WHERE invite_id = :inviteId AND state = 1")
    fun transitionInvite(inviteId: ByteArray, state: Int, atMs: Long): Int

    @Query("UPDATE invite_nonces SET bound_joiner_pubkey = :pubkey WHERE invite_id = :inviteId AND state = 1")
    fun bindInviteJoiner(inviteId: ByteArray, pubkey: ByteArray): Int

    @Query("SELECT COUNT(*) FROM seen_push_tickets WHERE ticket_id = :ticketId")
    fun seenTicketCount(ticketId: ByteArray): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun markPushTicketSeen(ticket: SeenPushTicketEntity): Long

    @Query("DELETE FROM seen_push_tickets WHERE processed_at_ms < :beforeMs")
    fun gcPushTickets(beforeMs: Long): Int
}
