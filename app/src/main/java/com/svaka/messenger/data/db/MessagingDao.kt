package com.svaka.messenger.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Upsert

@Dao
interface MessagingDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertMessage(message: MessageEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertMessageIfAbsent(message: MessageEntity): Long

    @Query("SELECT MAX(lamport) FROM messages WHERE conversation_id = :conversationId")
    fun maxLamport(conversationId: ByteArray): Long?

    @Query("SELECT * FROM outbox WHERE outbox_id = :outboxId LIMIT 1")
    fun outboxById(outboxId: ByteArray): OutboxEntity?

    @Query("SELECT * FROM outbox WHERE acked_at_ms IS NULL AND cancelled = 0 AND next_attempt_at_ms <= :nowMs ORDER BY next_attempt_at_ms ASC LIMIT :limit")
    fun dueOutbox(nowMs: Long, limit: Int): List<OutboxEntity>

    @Query("UPDATE outbox SET attempts = :attempts, next_attempt_at_ms = :nextAttemptAtMs, last_error_code = :lastErrorCode WHERE outbox_id = :outboxId")
    fun updateOutboxAttempt(outboxId: ByteArray, attempts: Int, nextAttemptAtMs: Long, lastErrorCode: Int?): Int

    @Query("UPDATE outbox SET acked_at_ms = :ackedAtMs WHERE outbox_id = :outboxId AND acked_at_ms IS NULL")
    fun ackOutbox(outboxId: ByteArray, ackedAtMs: Long): Int

    @Query("UPDATE outbox SET cancelled = 1 WHERE outbox_id = :outboxId AND acked_at_ms IS NULL")
    fun cancelOutbox(outboxId: ByteArray): Int

    @Query("SELECT * FROM relay_envelopes WHERE group_tag = :groupTag AND origin_device_id = :originDeviceId AND origin_seq >= :fromSeq AND origin_seq <= :toSeq ORDER BY origin_seq ASC")
    fun relayEnvelopesBySeq(groupTag: ByteArray, originDeviceId: ByteArray, fromSeq: Long, toSeq: Long): List<RelayEnvelopeEntity>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertRelayEnvelopeIfAbsent(row: RelayEnvelopeEntity): Long

    @Query("SELECT origin_seq FROM relay_envelopes WHERE group_tag = :groupTag AND origin_device_id = :originDeviceId ORDER BY origin_seq ASC")
    fun originSeqsFor(groupTag: ByteArray, originDeviceId: ByteArray): List<Long>

    @Upsert
    fun upsertMessage(message: MessageEntity)

    @Query("SELECT * FROM messages WHERE msg_id = :msgId")
    fun message(msgId: ByteArray): MessageEntity?

    @Query("SELECT * FROM group_states WHERE conversation_id = :conversationId LIMIT 1")
    fun groupStateByConversation(conversationId: ByteArray): GroupStateEntity?

    @Query("SELECT * FROM conversations WHERE kind = 1 AND family_group = 1 LIMIT 1")
    fun familyConversation(): ConversationEntity?

    @Query("SELECT * FROM conversations WHERE kind = 3 AND self_sync_owner = :owner LIMIT 1")
    fun selfSyncConversation(owner: ByteArray): ConversationEntity?

    @Query("UPDATE conversations SET read_receipts_enabled = :enabled WHERE conversation_id = :conversationId")
    fun updateReadReceipts(conversationId: ByteArray, enabled: Int): Int

    @Query("SELECT * FROM messages WHERE conversation_id = :conversationId ORDER BY lamport DESC, local_received_at_ms DESC LIMIT :limit OFFSET :offset")
    fun messagesPage(conversationId: ByteArray, limit: Int, offset: Int): List<MessageEntity>

    /**
     * Visible conversation page: control-only attachment key envelopes (`FILE_KEY`, kind 3) are
     * never rendered as chat rows and legacy rows already persisted are filtered out here.
     */
    @Query("SELECT * FROM messages WHERE conversation_id = :conversationId AND kind != 3 ORDER BY lamport DESC, local_received_at_ms DESC LIMIT :limit OFFSET :offset")
    fun messagesPageVisible(conversationId: ByteArray, limit: Int, offset: Int): List<MessageEntity>

    /** Legacy control-only attachment key rows still present for this conversation. */
    @Query("SELECT * FROM messages WHERE conversation_id = :conversationId AND kind = 3")
    fun hiddenKeyRows(conversationId: ByteArray): List<MessageEntity>

    /** Recent attachment meta rows (FILE_META=2, VOICE_NOTE_META=4) used to resolve blob details. */
    @Query("SELECT * FROM messages WHERE kind IN (2, 4) AND payload_cbor IS NOT NULL ORDER BY local_received_at_ms DESC LIMIT 500")
    fun attachmentMetaRows(): List<MessageEntity>

    @Query("SELECT * FROM messages WHERE conversation_id = :conversationId AND msg_id < :beforeMsgId ORDER BY lamport DESC LIMIT :limit")
    fun messagesBefore(conversationId: ByteArray, beforeMsgId: ByteArray, limit: Int): List<MessageEntity>

    @Query("UPDATE messages SET delivery_state = :state WHERE msg_id = :msgId")
    fun setDeliveryState(msgId: ByteArray, state: Int): Int

    @Query("UPDATE messages SET text_body = NULL, payload_cbor = NULL, delivery_state = :state, deleted_marker = :marker WHERE msg_id = :msgId")
    fun purgeMessageContent(msgId: ByteArray, state: Int, marker: Int): Int

    @Query("UPDATE messages SET deleted_marker = :marker WHERE msg_id = :msgId")
    fun setDeletedMarker(msgId: ByteArray, marker: Int): Int

    @Query("DELETE FROM messages WHERE msg_id = :msgId")
    fun hardDeleteMessage(msgId: ByteArray): Int

    @Query("SELECT * FROM messages WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= :nowMs ORDER BY expires_at_ms ASC LIMIT :limit")
    fun expiredMessages(nowMs: Long, limit: Int): List<MessageEntity>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertReceiptIfAbsent(receipt: MessageReceiptEntity): Long

    @Query("SELECT * FROM message_receipts WHERE msg_id = :msgId ORDER BY received_at_ms ASC")
    fun receipts(msgId: ByteArray): List<MessageReceiptEntity>

    // FTS4 standalone table: explicit delete then insert within the caller's transaction.
    @Query("DELETE FROM message_fts WHERE msg_id_hex = :msgIdHex")
    fun deleteFts(msgIdHex: String): Int

    @Query("INSERT INTO message_fts (msg_id_hex, text_body) VALUES (:msgIdHex, :text)")
    fun insertFts(msgIdHex: String, text: String)

    @Query("SELECT msg_id_hex FROM message_fts WHERE text_body MATCH :matchQuery ORDER BY rowid LIMIT :limit")
    fun searchFts(matchQuery: String, limit: Int): List<String>

    @Query("SELECT COUNT(*) FROM message_fts WHERE text_body MATCH :matchQuery")
    fun searchFtsCount(matchQuery: String): Int

    @Upsert
    fun upsertRelayEnvelope(envelope: RelayEnvelopeEntity)

    @Query("SELECT * FROM relay_envelopes WHERE envelope_hash = :hash")
    fun relayEnvelope(hash: ByteArray): RelayEnvelopeEntity?

    @Query("SELECT * FROM relay_envelopes WHERE is_relay_copy = 1 AND expiry_unix_sec > :nowSec ORDER BY expiry_unix_sec ASC")
    fun activeRelayCache(nowSec: Long): List<RelayEnvelopeEntity>

    @Query("DELETE FROM relay_envelopes WHERE is_relay_copy = 1 AND expiry_unix_sec <= :nowSec")
    fun gcRelayCache(nowSec: Long): Int

    @Query("UPDATE relay_envelopes SET acked = 1 WHERE envelope_hash = :hash")
    fun ackRelayEnvelope(hash: ByteArray): Int

    @Query("SELECT * FROM local_send_counters WHERE group_id = :groupId AND valid_until_epoch IS NULL LIMIT 1")
    fun activeSendCounter(groupId: ByteArray): LocalSendCounterEntity?

    @Query("SELECT * FROM local_send_counters WHERE group_tag = :groupTag")
    fun sendCounter(groupTag: ByteArray): LocalSendCounterEntity?

    @Upsert
    fun upsertSendCounter(counter: LocalSendCounterEntity)

    @Query("UPDATE local_send_counters SET valid_until_epoch = :epoch WHERE group_tag = :groupTag AND valid_until_epoch IS NULL")
    fun retireSendCounter(groupTag: ByteArray, epoch: Long): Int

    @Upsert
    fun upsertOriginFloor(floor: OriginSeqFloorEntity)

    @Query("SELECT * FROM origin_seq_floors WHERE group_tag = :groupTag AND origin_device_id = :originDeviceId")
    fun originFloor(groupTag: ByteArray, originDeviceId: ByteArray): OriginSeqFloorEntity?

    @Query("UPDATE origin_seq_floors SET first_available_seq = :seq, updated_at_ms = :atMs WHERE group_tag = :groupTag AND origin_device_id = :originDeviceId")
    fun raiseOriginFloor(groupTag: ByteArray, originDeviceId: ByteArray, seq: Long, atMs: Long): Int
}
