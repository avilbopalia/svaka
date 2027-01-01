package com.svaka.messenger.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Fts4
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "messages",
    foreignKeys = [
        ForeignKey(
            entity = ConversationEntity::class,
            parentColumns = ["conversation_id"],
            childColumns = ["conversation_id"],
            onDelete = ForeignKey.NO_ACTION,
        ),
    ],
    indices = [
        Index(value = ["conversation_id", "lamport", "local_received_at_ms"], name = "idx_messages_conv_time"),
        Index(value = ["expires_at_ms"], name = "idx_messages_expiry"),
    ],
)
data class MessageEntity(
    @PrimaryKey @ColumnInfo(name = "msg_id") val msgId: ByteArray,
    @ColumnInfo(name = "conversation_id") val conversationId: ByteArray,
    @ColumnInfo(name = "sender_device_id") val senderDeviceId: ByteArray,
    @ColumnInfo(name = "sender_member_id") val senderMemberId: ByteArray,
    @ColumnInfo(name = "lamport") val lamport: Long,
    @ColumnInfo(name = "local_received_at_ms") val localReceivedAtMs: Long,
    @ColumnInfo(name = "reply_to_msg_id") val replyToMsgId: ByteArray? = null,
    @ColumnInfo(name = "expires_at_ms") val expiresAtMs: Long? = null,
    @ColumnInfo(name = "kind") val kind: Int,
    @ColumnInfo(name = "text_body") val textBody: String? = null,
    @ColumnInfo(name = "payload_cbor") val payloadCbor: ByteArray? = null,
    @ColumnInfo(name = "delivery_state") val deliveryState: Int,
    @ColumnInfo(name = "is_outgoing") val isOutgoing: Int = 0,
    @ColumnInfo(name = "deleted_marker") val deletedMarker: Int = 0,
)

/**
 * Standalone FTS4 fallback per productmap 8.4 (SQLCipher FTS5 compilation is verified on device).
 * The indexed text lives inside the SQLCipher-encrypted database.
 */
@Entity(tableName = "message_fts")
@Fts4
data class MessageFtsEntity(
    @PrimaryKey @ColumnInfo(name = "rowid") val rowId: Int,
    @ColumnInfo(name = "msg_id_hex") val msgIdHex: String,
    @ColumnInfo(name = "text_body") val textBody: String,
)

@Entity(
    tableName = "message_receipts",
    primaryKeys = ["msg_id", "recipient_device_id", "receipt_type"],
    foreignKeys = [
        ForeignKey(
            entity = MessageEntity::class,
            parentColumns = ["msg_id"],
            childColumns = ["msg_id"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
)
data class MessageReceiptEntity(
    @ColumnInfo(name = "msg_id") val msgId: ByteArray,
    @ColumnInfo(name = "recipient_device_id") val recipientDeviceId: ByteArray,
    @ColumnInfo(name = "recipient_member_id") val recipientMemberId: ByteArray,
    @ColumnInfo(name = "receipt_type") val receiptType: Int,
    @ColumnInfo(name = "received_at_ms") val receivedAtMs: Long,
)
