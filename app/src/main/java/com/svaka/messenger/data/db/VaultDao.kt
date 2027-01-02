package com.svaka.messenger.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Upsert

@Dao
interface VaultDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertBlob(blob: BlobEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertBlobIfAbsent(blob: BlobEntity): Long

    @Query("SELECT * FROM blobs ORDER BY blob_id ASC")
    fun allBlobs(): List<BlobEntity>

    @Query("SELECT * FROM sealed_dek_envelopes ORDER BY blob_id ASC")
    fun allSealedDeks(): List<SealedDekEnvelopeEntity>

    @Query("SELECT * FROM vault_manifests ORDER BY file_version_id ASC")
    fun allManifests(): List<VaultManifestEntity>

    @Query("SELECT * FROM blobs WHERE blob_id = :blobId")
    fun blob(blobId: String): BlobEntity?

    @Query("SELECT * FROM blobs WHERE cipher_sha256 = :sha256")
    fun blobByCipherHash(sha256: ByteArray): BlobEntity?

    @Query("SELECT COUNT(*) FROM blob_references WHERE blob_id = :blobId")
    fun referenceCount(blobId: String): Int

    @Query("DELETE FROM blobs WHERE blob_id = :blobId")
    fun deleteBlob(blobId: String): Int

    @Query(
        "SELECT b.* FROM blobs b WHERE NOT EXISTS (SELECT 1 FROM blob_references r WHERE r.blob_id = b.blob_id) " +
            "AND NOT EXISTS (SELECT 1 FROM partial_blobs p WHERE p.blob_id = b.blob_id) AND b.committed_at_ms < :olderThanMs",
    )
    fun unreferencedBlobsOlderThan(olderThanMs: Long): List<BlobEntity>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertBlobReferenceIfAbsent(ref: BlobReferenceEntity): Long

    @Query("DELETE FROM blob_references WHERE owner_kind = :ownerKind AND owner_id = :ownerId AND blob_id = :blobId")
    fun deleteBlobReference(ownerKind: Int, ownerId: ByteArray, blobId: String): Int

    @Query("DELETE FROM blob_references WHERE owner_kind = :ownerKind AND owner_id = :ownerId")
    fun deleteAllBlobReferencesForOwner(ownerKind: Int, ownerId: ByteArray): Int

    /** Releases message-attachment references to [blobId]; vault manifest references are untouched. */
    @Query("DELETE FROM blob_references WHERE owner_kind = 1 AND blob_id = :blobId")
    fun deleteAttachmentReferencesForBlob(blobId: String): Int

    @Query("SELECT * FROM blob_references WHERE blob_id = :blobId")
    fun blobReferences(blobId: String): List<BlobReferenceEntity>

    @Upsert
    fun upsertPartialBlob(partial: PartialBlobEntity)

    @Query("SELECT * FROM partial_blobs WHERE blob_id = :blobId")
    fun partialBlob(blobId: String): PartialBlobEntity?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertPartialInterval(interval: PartialBlobIntervalEntity): Long

    @Query("SELECT * FROM partial_blob_intervals WHERE blob_id = :blobId ORDER BY start_offset ASC")
    fun partialIntervals(blobId: String): List<PartialBlobIntervalEntity>

    @Query("DELETE FROM partial_blob_intervals WHERE blob_id = :blobId")
    fun deletePartialIntervals(blobId: String): Int

    @Query("DELETE FROM partial_blobs WHERE blob_id = :blobId")
    fun deletePartialBlob(blobId: String): Int

    @Query("SELECT * FROM partial_blobs WHERE last_active_ms < :olderThanMs")
    fun stalePartialBlobs(olderThanMs: Long): List<PartialBlobEntity>

    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertManifest(manifest: VaultManifestEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertManifestIfAbsent(manifest: VaultManifestEntity): Long

    @Query("SELECT * FROM vault_manifests WHERE file_version_id = :versionId")
    fun manifest(versionId: ByteArray): VaultManifestEntity?

    @Query("SELECT * FROM vault_manifests WHERE manifest_hash = :hash")
    fun manifestByHash(hash: ByteArray): VaultManifestEntity?

    @Query("SELECT * FROM vault_manifests WHERE scope_type = :scopeType AND tombstone = 0 AND (:owner IS NULL OR scope_owner_member_id = :owner) ORDER BY folder_path, filename, created_at_ms DESC")
    fun activeManifests(scopeType: Int, owner: ByteArray?): List<VaultManifestEntity>

    /** Active Vault scope holding [blobId] (null when the attachment is not saved in Vault). */
    @Query("SELECT scope_type FROM vault_manifests WHERE blob_id = :blobId AND tombstone = 0 ORDER BY created_at_ms DESC LIMIT 1")
    fun activeManifestScopeForBlob(blobId: String): Int?

    /**
     * Active manifests matching the same attachment blob id or the same ciphertext checksum
     * (cipher_sha256) — used to detect duplicate saves before creating a new Vault entry.
     */
    @Query("SELECT * FROM vault_manifests WHERE tombstone = 0 AND (blob_id = :blobId OR cipher_sha256 = :cipherSha256) ORDER BY created_at_ms DESC")
    fun activeManifestsMatchingFile(blobId: String, cipherSha256: ByteArray): List<VaultManifestEntity>

    @Query("SELECT * FROM vault_manifests WHERE file_id = :fileId ORDER BY created_at_ms DESC")
    fun manifestVersions(fileId: ByteArray): List<VaultManifestEntity>

    @Query("SELECT * FROM vault_manifests WHERE tombstone = 1 AND purge_after_ms IS NOT NULL AND purge_after_ms <= :nowMs")
    fun purgeableManifests(nowMs: Long): List<VaultManifestEntity>

    @Query("UPDATE vault_manifests SET tombstone = 1, purge_after_ms = :purgeAfterMs WHERE file_version_id = :versionId")
    fun tombstoneManifest(versionId: ByteArray, purgeAfterMs: Long): Int

    @Query("DELETE FROM vault_manifests WHERE file_version_id = :versionId")
    fun deleteManifest(versionId: ByteArray): Int

    @Upsert
    fun upsertSealedDek(envelope: SealedDekEnvelopeEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertSealedDekIfAbsent(envelope: SealedDekEnvelopeEntity): Long

    @Query("SELECT * FROM sealed_dek_envelopes WHERE blob_id = :blobId")
    fun sealedDek(blobId: String): SealedDekEnvelopeEntity?

    @Query("DELETE FROM sealed_dek_envelopes WHERE blob_id = :blobId")
    fun deleteSealedDek(blobId: String): Int
}

@Dao
interface SafetyDao {
    @Upsert
    fun upsertSafetyVerification(verification: SafetyVerificationEntity)

    @Query("SELECT * FROM safety_verifications WHERE member_id = :memberId AND pubkeys_set_hash = :hash")
    fun safetyVerification(memberId: ByteArray, hash: ByteArray): SafetyVerificationEntity?

    @Query("DELETE FROM safety_verifications WHERE member_id = :memberId AND pubkeys_set_hash != :currentHash")
    fun pruneStaleSafetyVerifications(memberId: ByteArray, currentHash: ByteArray): Int

    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insertSecurityEvent(event: SecurityEventEntity)

    @Query("SELECT * FROM security_events ORDER BY occurred_at_ms DESC LIMIT :limit")
    fun recentSecurityEvents(limit: Int): List<SecurityEventEntity>

    @Query("SELECT COUNT(*) FROM security_events WHERE acknowledged_at_ms IS NULL")
    fun unacknowledgedSecurityEventCount(): Int

    @Query("UPDATE security_events SET acknowledged_at_ms = :atMs WHERE event_id = :eventId AND acknowledged_at_ms IS NULL")
    fun acknowledgeSecurityEvent(eventId: ByteArray, atMs: Long): Int

    @Upsert
    fun upsertCallHistory(call: CallHistoryEntity)

    @Query("SELECT * FROM call_history ORDER BY started_at_ms DESC LIMIT :limit")
    fun recentCalls(limit: Int): List<CallHistoryEntity>
}
