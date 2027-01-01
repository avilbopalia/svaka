package com.svaka.messenger.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "family_meta")
data class FamilyMetaEntity(
    @PrimaryKey @ColumnInfo(name = "family_id") val familyId: ByteArray,
    @ColumnInfo(name = "genesis_hash") val genesisHash: ByteArray,
    @ColumnInfo(name = "genesis_cbor") val genesisCbor: ByteArray,
    @ColumnInfo(name = "roster_version") val rosterVersion: Long,
    @ColumnInfo(name = "current_roster_hash") val currentRosterHash: ByteArray,
)

@Entity(tableName = "members")
data class MemberEntity(
    @PrimaryKey @ColumnInfo(name = "member_id") val memberId: ByteArray,
    @ColumnInfo(name = "role") val role: Int,
    @ColumnInfo(name = "status") val status: Int,
    @ColumnInfo(name = "display_name") val displayName: String,
    @ColumnInfo(name = "avatar_blob_id") val avatarBlobId: String? = null,
    @ColumnInfo(name = "profile_delegation") val profileDelegation: ByteArray,
    @ColumnInfo(name = "removed_at_ms") val removedAtMs: Long? = null,
)

@Entity(
    tableName = "devices",
    foreignKeys = [
        ForeignKey(
            entity = MemberEntity::class,
            parentColumns = ["member_id"],
            childColumns = ["member_id"],
            onDelete = ForeignKey.RESTRICT,
        ),
    ],
    indices = [
        Index(value = ["member_id", "status"], name = "idx_devices_member"),
        Index(value = ["keystore_pubkey_sec1"], unique = true),
    ],
)
data class DeviceEntity(
    @PrimaryKey @ColumnInfo(name = "device_id") val deviceId: ByteArray,
    @ColumnInfo(name = "member_id") val memberId: ByteArray,
    @ColumnInfo(name = "keystore_pubkey_sec1") val keystorePubkeySec1: ByteArray,
    @ColumnInfo(name = "transport_pubkey") val transportPubkey: ByteArray,
    @ColumnInfo(name = "transport_key_cert") val transportKeyCert: ByteArray,
    @ColumnInfo(name = "security_level") val securityLevel: Int,
    @ColumnInfo(name = "boot_state") val bootState: Int,
    @ColumnInfo(name = "attested_at_ms") val attestedAtMs: Long,
    @ColumnInfo(name = "crl_checked_at_ms") val crlCheckedAtMs: Long,
    @ColumnInfo(name = "status") val status: Int,
    @ColumnInfo(name = "revoked_at_ms") val revokedAtMs: Long? = null,
    @ColumnInfo(name = "last_contact_ms") val lastContactMs: Long = 0,
)

@Entity(
    tableName = "push_targets",
    foreignKeys = [
        ForeignKey(
            entity = DeviceEntity::class,
            parentColumns = ["device_id"],
            childColumns = ["device_id"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
)
data class PushTargetEntity(
    @PrimaryKey @ColumnInfo(name = "device_id") val deviceId: ByteArray,
    @ColumnInfo(name = "endpoint_url") val endpointUrl: String,
    @ColumnInfo(name = "p256dh_pub") val p256dhPub: ByteArray,
    @ColumnInfo(name = "auth_secret") val authSecret: ByteArray,
    @ColumnInfo(name = "vapid_pubkey") val vapidPubkey: ByteArray? = null,
    @ColumnInfo(name = "updated_at_ms") val updatedAtMs: Long,
)

@Entity(
    tableName = "invite_nonces",
    indices = [Index(value = ["state", "expiry_unix_sec"], name = "idx_invite_state_expiry")],
)
data class InviteNonceEntity(
    @PrimaryKey @ColumnInfo(name = "invite_id") val inviteId: ByteArray,
    @ColumnInfo(name = "state") val state: Int,
    @ColumnInfo(name = "mode") val mode: Int,
    @ColumnInfo(name = "target_member_id") val targetMemberId: ByteArray? = null,
    @ColumnInfo(name = "role") val role: Int,
    @ColumnInfo(name = "expiry_unix_sec") val expiryUnixSec: Long,
    @ColumnInfo(name = "secret_enc") val secretEnc: ByteArray,
    @ColumnInfo(name = "bootstrap_priv_key_pkcs8_enc") val bootstrapPrivKeyPkcs8Enc: ByteArray,
    @ColumnInfo(name = "bound_joiner_pubkey") val boundJoinerPubkey: ByteArray? = null,
    @ColumnInfo(name = "created_at_ms") val createdAtMs: Long,
    @ColumnInfo(name = "terminal_at_ms") val terminalAtMs: Long? = null,
)

@Entity(
    tableName = "safety_verifications",
    primaryKeys = ["member_id", "pubkeys_set_hash"],
)
data class SafetyVerificationEntity(
    @ColumnInfo(name = "member_id") val memberId: ByteArray,
    @ColumnInfo(name = "pubkeys_set_hash") val pubkeysSetHash: ByteArray,
    @ColumnInfo(name = "verified_at_ms") val verifiedAtMs: Long,
)

@Entity(tableName = "security_events")
data class SecurityEventEntity(
    @PrimaryKey @ColumnInfo(name = "event_id") val eventId: ByteArray,
    @ColumnInfo(name = "occurred_at_ms") val occurredAtMs: Long,
    @ColumnInfo(name = "event_type") val eventType: Int,
    @ColumnInfo(name = "actor_device_id") val actorDeviceId: ByteArray? = null,
    @ColumnInfo(name = "subject_id") val subjectId: ByteArray? = null,
    @ColumnInfo(name = "event_cbor") val eventCbor: ByteArray,
    @ColumnInfo(name = "acknowledged_at_ms") val acknowledgedAtMs: Long? = null,
)
