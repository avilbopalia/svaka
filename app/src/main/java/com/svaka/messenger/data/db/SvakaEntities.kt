package com.svaka.messenger.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/** One conversation row. Only columns needed before the full W2 schema are declared here. */
@Entity(
    tableName = "conversations",
    indices = [
        Index(value = ["member_a", "member_b"], unique = true, name = "idx_conv_direct_pair"),
        Index(value = ["self_sync_owner"], unique = true, name = "idx_conv_self_sync"),
    ],
)
data class ConversationEntity(
    @PrimaryKey @ColumnInfo(name = "conversation_id") val conversationId: ByteArray,
    @ColumnInfo(name = "kind") val kind: Int,
    @ColumnInfo(name = "member_a") val memberA: ByteArray? = null,
    @ColumnInfo(name = "member_b") val memberB: ByteArray? = null,
    @ColumnInfo(name = "self_sync_owner") val selfSyncOwner: ByteArray? = null,
    @ColumnInfo(name = "family_group") val familyGroup: Int = 0,
    @ColumnInfo(name = "read_receipts_enabled") val readReceiptsEnabled: Int = 0,
    @ColumnInfo(name = "typing_enabled") val typingEnabled: Int = 0,
    @ColumnInfo(name = "disappearing_sec") val disappearingSec: Int = 0,
    @ColumnInfo(name = "notif_privacy") val notifPrivacy: Int = 2,
    @ColumnInfo(name = "muted") val muted: Int = 0,
    @ColumnInfo(name = "group_descriptor") val groupDescriptor: ByteArray,
)

@Entity(
    tableName = "group_states",
    foreignKeys = [
        ForeignKey(
            entity = ConversationEntity::class,
            parentColumns = ["conversation_id"],
            childColumns = ["conversation_id"],
            onDelete = ForeignKey.NO_ACTION,
        ),
    ],
    indices = [Index(value = ["conversation_id"], unique = true)],
)
data class GroupStateEntity(
    @PrimaryKey @ColumnInfo(name = "group_id") val groupId: ByteArray,
    @ColumnInfo(name = "conversation_id") val conversationId: ByteArray,
    @ColumnInfo(name = "storage_version") val storageVersion: Long,
    @ColumnInfo(name = "epoch") val epoch: Long,
    @ColumnInfo(name = "last_commit_seq") val lastCommitSeq: Long,
    @ColumnInfo(name = "last_commit_hash") val lastCommitHash: ByteArray,
    @ColumnInfo(name = "sequencer_term") val sequencerTerm: Long = 0,
    @ColumnInfo(name = "state_encoding") val stateEncoding: Int,
    @ColumnInfo(name = "state_payload") val statePayload: ByteArray,
)

@Entity(
    tableName = "commit_log",
    primaryKeys = ["group_id", "commit_seq"],
    foreignKeys = [
        ForeignKey(
            entity = GroupStateEntity::class,
            parentColumns = ["group_id"],
            childColumns = ["group_id"],
            onDelete = ForeignKey.NO_ACTION,
        ),
    ],
    indices = [Index(value = ["group_id", "commit_hash"], unique = true)],
)
data class CommitLogEntity(
    @ColumnInfo(name = "group_id") val groupId: ByteArray,
    @ColumnInfo(name = "commit_seq") val commitSeq: Long,
    @ColumnInfo(name = "epoch_from") val epochFrom: Long,
    @ColumnInfo(name = "previous_commit_hash") val previousCommitHash: ByteArray,
    @ColumnInfo(name = "commit_hash") val commitHash: ByteArray,
    @ColumnInfo(name = "sequencer_term") val sequencerTerm: Long,
    @ColumnInfo(name = "envelope_bytes") val envelopeBytes: ByteArray,
)

@Entity(tableName = "processed_mls_ciphertext_hashes")
data class ProcessedMlsHashEntity(
    @PrimaryKey @ColumnInfo(name = "cipher_hash") val cipherHash: ByteArray,
    @ColumnInfo(name = "group_id") val groupId: ByteArray,
    @ColumnInfo(name = "processed_at_ms") val processedAtMs: Long,
)

@Entity(
    tableName = "outbox",
    indices = [Index(value = ["cancelled", "acked_at_ms", "next_attempt_at_ms"], name = "idx_outbox_pending")],
)
data class OutboxEntity(
    @PrimaryKey @ColumnInfo(name = "outbox_id") val outboxId: ByteArray,
    @ColumnInfo(name = "target_delivery_key") val targetDeliveryKey: ByteArray,
    @ColumnInfo(name = "target_group_id") val targetGroupId: ByteArray,
    @ColumnInfo(name = "target_kind") val targetKind: Int,
    @ColumnInfo(name = "target_device_id") val targetDeviceId: ByteArray? = null,
    @ColumnInfo(name = "outer_envelope_bytes") val outerEnvelopeBytes: ByteArray,
    @ColumnInfo(name = "attempts") val attempts: Int = 0,
    @ColumnInfo(name = "next_attempt_at_ms") val nextAttemptAtMs: Long = 0,
    @ColumnInfo(name = "last_error_code") val lastErrorCode: Int? = null,
    @ColumnInfo(name = "created_at_ms") val createdAtMs: Long,
    @ColumnInfo(name = "acked_at_ms") val ackedAtMs: Long? = null,
    @ColumnInfo(name = "cancelled") val cancelled: Int = 0,
)
