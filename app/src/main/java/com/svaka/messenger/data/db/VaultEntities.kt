package com.svaka.messenger.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "blobs",
    indices = [Index(value = ["cipher_sha256"], unique = true)],
)
data class BlobEntity(
    @PrimaryKey @ColumnInfo(name = "blob_id") val blobId: String,
    @ColumnInfo(name = "cipher_sha256") val cipherSha256: ByteArray,
    @ColumnInfo(name = "size_bytes") val sizeBytes: Long,
    @ColumnInfo(name = "committed_at_ms") val committedAtMs: Long,
)

@Entity(tableName = "partial_blobs")
data class PartialBlobEntity(
    @PrimaryKey @ColumnInfo(name = "blob_id") val blobId: String,
    @ColumnInfo(name = "expected_cipher_sha256") val expectedCipherSha256: ByteArray,
    @ColumnInfo(name = "expected_cipher_size") val expectedCipherSize: Long,
    @ColumnInfo(name = "temp_file_name") val tempFileName: String,
    @ColumnInfo(name = "last_active_ms") val lastActiveMs: Long,
)

@Entity(
    tableName = "partial_blob_intervals",
    primaryKeys = ["blob_id", "start_offset", "end_offset_exclusive"],
    foreignKeys = [
        ForeignKey(
            entity = PartialBlobEntity::class,
            parentColumns = ["blob_id"],
            childColumns = ["blob_id"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
)
data class PartialBlobIntervalEntity(
    @ColumnInfo(name = "blob_id") val blobId: String,
    @ColumnInfo(name = "start_offset") val startOffset: Long,
    @ColumnInfo(name = "end_offset_exclusive") val endOffsetExclusive: Long,
)

@Entity(
    tableName = "vault_manifests",
    indices = [
        Index(value = ["file_id", "created_at_ms"], name = "idx_vault_file"),
        Index(value = ["tombstone", "purge_after_ms"], name = "idx_vault_tombstone"),
        Index(value = ["manifest_hash"], unique = true),
    ],
)
data class VaultManifestEntity(
    @PrimaryKey @ColumnInfo(name = "file_version_id") val fileVersionId: ByteArray,
    @ColumnInfo(name = "file_id") val fileId: ByteArray,
    @ColumnInfo(name = "scope_type") val scopeType: Int,
    @ColumnInfo(name = "scope_owner_member_id") val scopeOwnerMemberId: ByteArray? = null,
    @ColumnInfo(name = "parent_version_hash") val parentVersionHash: ByteArray? = null,
    @ColumnInfo(name = "folder_path") val folderPath: String,
    @ColumnInfo(name = "filename") val filename: String,
    @ColumnInfo(name = "mime_type") val mimeType: String,
    @ColumnInfo(name = "plain_size_bytes") val plainSizeBytes: Long,
    @ColumnInfo(name = "cipher_size_bytes") val cipherSizeBytes: Long,
    @ColumnInfo(name = "cipher_sha256") val cipherSha256: ByteArray,
    @ColumnInfo(name = "blob_id") val blobId: String,
    @ColumnInfo(name = "writer_device_id") val writerDeviceId: ByteArray,
    @ColumnInfo(name = "created_at_ms") val createdAtMs: Long,
    @ColumnInfo(name = "tombstone") val tombstone: Int = 0,
    @ColumnInfo(name = "purge_after_ms") val purgeAfterMs: Long? = null,
    @ColumnInfo(name = "manifest_cbor") val manifestCbor: ByteArray,
    @ColumnInfo(name = "manifest_hash") val manifestHash: ByteArray,
)

@Entity(tableName = "sealed_dek_envelopes")
data class SealedDekEnvelopeEntity(
    @PrimaryKey @ColumnInfo(name = "blob_id") val blobId: String,
    @ColumnInfo(name = "sealed_dek") val sealedDek: ByteArray,
    @ColumnInfo(name = "aad_bytes") val aadBytes: ByteArray,
    @ColumnInfo(name = "sealed_at_ms") val sealedAtMs: Long,
)

@Entity(
    tableName = "blob_references",
    primaryKeys = ["owner_kind", "owner_id", "blob_id"],
    indices = [Index(value = ["blob_id"], name = "idx_blob_refs_blob")],
)
data class BlobReferenceEntity(
    @ColumnInfo(name = "owner_kind") val ownerKind: Int,
    @ColumnInfo(name = "owner_id") val ownerId: ByteArray,
    @ColumnInfo(name = "blob_id") val blobId: String,
    @ColumnInfo(name = "created_at_ms") val createdAtMs: Long,
)
