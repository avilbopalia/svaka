package com.svaka.messenger.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface MlsPersistenceDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertConversation(row: ConversationEntity)

    @Query("SELECT * FROM conversations ORDER BY conversation_id ASC")
    fun allConversations(): List<ConversationEntity>

    @Query("SELECT * FROM conversations WHERE conversation_id = :conversationId LIMIT 1")
    fun conversation(conversationId: ByteArray): ConversationEntity?

    @Query("SELECT * FROM group_states WHERE group_id = :groupId LIMIT 1")
    fun getGroupState(groupId: ByteArray): GroupStateEntity?

    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertInitialGroupState(row: GroupStateEntity)

    @Query(
        "UPDATE group_states SET storage_version = :newVersion, epoch = :nextEpoch, " +
            "last_commit_seq = :commitSeq, last_commit_hash = :commitHash, " +
            "state_encoding = :stateEncoding, state_payload = :statePayload " +
            "WHERE group_id = :groupId AND storage_version = :expectedVersion",
    )
    fun casUpdateGroupState(
        groupId: ByteArray,
        expectedVersion: Long,
        newVersion: Long,
        nextEpoch: Long,
        commitSeq: Long,
        commitHash: ByteArray,
        stateEncoding: Int,
        statePayload: ByteArray,
    ): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertCommitLogIfAbsent(row: CommitLogEntity): Long

    @Query("SELECT * FROM commit_log WHERE group_id = :groupId ORDER BY commit_seq ASC")
    fun commitLog(groupId: ByteArray): List<CommitLogEntity>

    @Query("SELECT COUNT(*) FROM processed_mls_ciphertext_hashes WHERE cipher_hash = :hash LIMIT 1")
    fun processedCount(hash: ByteArray): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertProcessedHashIfAbsent(row: ProcessedMlsHashEntity): Long

    @Query("SELECT * FROM processed_mls_ciphertext_hashes ORDER BY processed_at_ms ASC")
    fun processedHashes(): List<ProcessedMlsHashEntity>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertOutboxIfAbsent(row: OutboxEntity): Long

    @Query("SELECT * FROM outbox ORDER BY created_at_ms ASC, outbox_id ASC")
    fun outboxRows(): List<OutboxEntity>
}
