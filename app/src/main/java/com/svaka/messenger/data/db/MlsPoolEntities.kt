package com.svaka.messenger.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "sequencer_grants",
    primaryKeys = ["group_id", "term"],
)
data class SequencerGrantEntity(
    @ColumnInfo(name = "group_id") val groupId: ByteArray,
    @ColumnInfo(name = "term") val term: Long,
    @ColumnInfo(name = "grant_cbor") val grantCbor: ByteArray,
    @ColumnInfo(name = "signatures_blob") val signaturesBlob: ByteArray,
)

@Entity(
    tableName = "available_key_packages",
    indices = [Index(value = ["target_device_id", "expires_at_sec"], name = "idx_kp_pool_expiry")],
)
data class AvailableKeyPackageEntity(
    @PrimaryKey @ColumnInfo(name = "key_package_hash") val keyPackageHash: ByteArray,
    @ColumnInfo(name = "target_device_id") val targetDeviceId: ByteArray,
    @ColumnInfo(name = "member_id") val memberId: ByteArray,
    @ColumnInfo(name = "wrapper_bytes") val wrapperBytes: ByteArray,
    @ColumnInfo(name = "expires_at_sec") val expiresAtSec: Long,
    @ColumnInfo(name = "batch_id") val batchId: ByteArray,
)

@Entity(tableName = "issued_key_package_log")
data class IssuedKeyPackageLogEntity(
    @PrimaryKey @ColumnInfo(name = "key_package_hash") val keyPackageHash: ByteArray,
    @ColumnInfo(name = "used_in_commit_hash") val usedInCommitHash: ByteArray? = null,
    @ColumnInfo(name = "issued_at_ms") val issuedAtMs: Long,
)

@Entity(
    tableName = "local_send_counters",
    indices = [Index(value = ["group_id"], name = "idx_local_send_group")],
)
data class LocalSendCounterEntity(
    @PrimaryKey @ColumnInfo(name = "group_tag") val groupTag: ByteArray,
    @ColumnInfo(name = "group_id") val groupId: ByteArray,
    @ColumnInfo(name = "last_origin_seq") val lastOriginSeq: Long,
    @ColumnInfo(name = "valid_from_epoch") val validFromEpoch: Long,
    @ColumnInfo(name = "valid_until_epoch") val validUntilEpoch: Long? = null,
)

@Entity(
    tableName = "origin_seq_floors",
    primaryKeys = ["group_tag", "origin_device_id"],
)
data class OriginSeqFloorEntity(
    @ColumnInfo(name = "group_tag") val groupTag: ByteArray,
    @ColumnInfo(name = "origin_device_id") val originDeviceId: ByteArray,
    @ColumnInfo(name = "first_available_seq") val firstAvailableSeq: Long = 1,
    @ColumnInfo(name = "updated_at_ms") val updatedAtMs: Long,
)

@Entity(
    tableName = "relay_envelopes",
    indices = [
        Index(
            value = ["group_tag", "origin_device_id", "origin_seq"],
            unique = true,
            name = "idx_relay_unique",
        ),
        Index(value = ["is_relay_copy", "expiry_unix_sec"], name = "idx_relay_expiry"),
    ],
)
data class RelayEnvelopeEntity(
    @PrimaryKey @ColumnInfo(name = "envelope_hash") val envelopeHash: ByteArray,
    @ColumnInfo(name = "group_tag") val groupTag: ByteArray,
    @ColumnInfo(name = "origin_device_id") val originDeviceId: ByteArray,
    @ColumnInfo(name = "origin_seq") val originSeq: Long,
    @ColumnInfo(name = "expiry_unix_sec") val expiryUnixSec: Long,
    @ColumnInfo(name = "cached_at_ms") val cachedAtMs: Long,
    @ColumnInfo(name = "outer_wire_bytes") val outerWireBytes: ByteArray,
    @ColumnInfo(name = "is_relay_copy") val isRelayCopy: Int,
    @ColumnInfo(name = "acked") val acked: Int = 0,
)

@Entity(
    tableName = "seen_push_tickets",
    indices = [Index(value = ["processed_at_ms"], name = "idx_seen_push_gc")],
)
data class SeenPushTicketEntity(
    @PrimaryKey @ColumnInfo(name = "ticket_id") val ticketId: ByteArray,
    @ColumnInfo(name = "processed_at_ms") val processedAtMs: Long,
)

@Entity(tableName = "call_history")
data class CallHistoryEntity(
    @PrimaryKey @ColumnInfo(name = "call_session_id") val callSessionId: ByteArray,
    @ColumnInfo(name = "peer_member_id") val peerMemberId: ByteArray? = null,
    @ColumnInfo(name = "mode") val mode: Int,
    @ColumnInfo(name = "direction") val direction: Int,
    @ColumnInfo(name = "started_at_ms") val startedAtMs: Long,
    @ColumnInfo(name = "duration_ms") val durationMs: Long = 0,
    @ColumnInfo(name = "relay_used") val relayUsed: Int = 0,
)
