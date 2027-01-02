package com.svaka.messenger.vault.media

import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.VaultManifestEntity
import com.svaka.messenger.vault.crypto.SealedDekIntake
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import java.io.InputStream
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Live vault SAF import (FF-11): picked plaintext streams into an immutable `.svblob` with a
 * fresh DEK sealed to the local Vault Envelope (via [AttachmentImportService]), then one
 * `vault_manifests` row binds file identity to that blob. Nothing plaintext touches disk.
 * Cross-device manifest conflict handling is layered on `fileId`/`parentVersionHash` by the
 * sync engine; local import always creates a new `fileId` + version.
 */
class VaultImportService(
    private val importService: AttachmentImportService,
    private val database: SvakaDatabase,
    private val writerDeviceId: ByteArray,
    private val random: SecureRandom = SecureRandom(),
    private val clock: () -> Long = System::currentTimeMillis,
) {
    init {
        require(writerDeviceId.size == 32) { "writerDeviceId must be 32 bytes" }
    }

    data class ImportedVaultFile(
        val fileId: ByteArray,
        val fileVersionId: ByteArray,
        val blobId: String,
        val filename: String,
    )

    fun importStream(
        source: InputStream,
        plainSizeBytes: Long,
        mimeType: String,
        filename: String,
        scopeType: Int,
        scopeOwnerMemberId: ByteArray?,
        folderPath: String,
    ): ImportedVaultFile {
        require(scopeType == SCOPE_FAMILY || scopeType == SCOPE_PERSONAL) { "unknown vault scope $scopeType" }
        require(filename.isNotBlank()) { "filename required" }
        if (scopeType == SCOPE_PERSONAL) {
            require(scopeOwnerMemberId != null && scopeOwnerMemberId.size == 16) { "personal scope requires owner member id" }
        }
        val fileId = ByteArray(16).also { random.nextBytes(it) }
        val imported = importService.importStream(
            source = source,
            plainSizeBytes = plainSizeBytes,
            mimeType = mimeType,
            filename = filename.take(MAX_FILENAME),
            ownerKind = SealedDekIntake.OWNER_VAULT_MANIFEST,
            ownerId = fileId,
        )
        try {
            val manifest = buildManifest(
                imported = imported,
                fileId = fileId,
                scopeType = scopeType,
                scopeOwnerMemberId = scopeOwnerMemberId,
                folderPath = folderPath.ifBlank { "/" },
                writerDeviceId = writerDeviceId,
                createdAtMs = clock(),
            )
            database.runInTransaction { database.vaultDao().insertManifest(manifest) }
            return ImportedVaultFile(fileId, manifest.fileVersionId, imported.blobId, imported.filename)
        } catch (e: Exception) {
            // Blob + sealed DEK committed by importStream are unreferenced without a manifest;
            // remove them in the same best-effort cleanup so GC never sees a phantom file.
            runCatching {
                database.runInTransaction {
                    val dao = database.vaultDao()
                    dao.deleteBlobReference(SealedDekIntake.OWNER_VAULT_MANIFEST, fileId, imported.blobId)
                    dao.deleteSealedDek(imported.blobId)
                    dao.deleteBlob(imported.blobId)
                }
            }
            throw e
        } finally {
            imported.wipeDek()
        }
    }

    companion object {
        const val SCOPE_FAMILY = 1
        const val SCOPE_PERSONAL = 2
        const val MAX_FILENAME = 256

        /** Deterministic canonical-CBOR manifest body; `manifestHash = SHA-256(manifestCbor)`. */
        fun buildManifest(
            imported: ImportedAttachment,
            fileId: ByteArray,
            scopeType: Int,
            scopeOwnerMemberId: ByteArray?,
            folderPath: String,
            writerDeviceId: ByteArray,
            createdAtMs: Long,
        ): VaultManifestEntity = buildManifestForBlob(
            blobId = imported.blobId,
            filename = imported.filename,
            mimeType = imported.mimeType,
            plainSizeBytes = imported.plainSizeBytes,
            cipherSizeBytes = imported.cipherSizeBytes,
            cipherSha256 = imported.cipherSha256,
            fileId = fileId,
            scopeType = scopeType,
            scopeOwnerMemberId = scopeOwnerMemberId,
            folderPath = folderPath,
            writerDeviceId = writerDeviceId,
            createdAtMs = createdAtMs,
        )

        /**
         * Builds a manifest for an existing immutable blob (FF-11 "Save chat attachment to Vault"):
         * links the ciphertext by reference without re-encrypting or duplicating blob storage.
         */
        fun buildManifestForBlob(
            blobId: String,
            filename: String,
            mimeType: String,
            plainSizeBytes: Long,
            cipherSizeBytes: Long,
            cipherSha256: ByteArray,
            fileId: ByteArray,
            scopeType: Int,
            scopeOwnerMemberId: ByteArray?,
            folderPath: String,
            writerDeviceId: ByteArray,
            createdAtMs: Long,
            parentVersionHash: ByteArray? = null,
        ): VaultManifestEntity {
            require(fileId.size == 16) { "fileId must be 16 bytes" }
            val fileVersionId = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val cbor = CanonicalCbor.encode(
                CborMapBuilder()
                    .put(1, 1L)
                    .put(2, fileId)
                    .put(3, fileVersionId)
                    .put(4, blobId)
                    .put(5, filename)
                    .put(6, mimeType)
                    .put(7, plainSizeBytes)
                    .put(8, cipherSizeBytes)
                    .put(9, cipherSha256)
                    .put(10, scopeType.toLong())
                    .put(11, folderPath)
                    .put(12, writerDeviceId)
                    .put(13, createdAtMs)
                    .put(
                        14,
                        scopeOwnerMemberId?.let { com.svaka.messenger.wire.CborValue.Bytes(it) }
                            ?: com.svaka.messenger.wire.CborValue.Null,
                    )
                    .build(),
            )
            return VaultManifestEntity(
                fileVersionId = fileVersionId,
                fileId = fileId,
                scopeType = scopeType,
                scopeOwnerMemberId = scopeOwnerMemberId,
                parentVersionHash = parentVersionHash?.copyOf(),
                folderPath = folderPath,
                filename = filename,
                mimeType = mimeType,
                plainSizeBytes = plainSizeBytes,
                cipherSizeBytes = cipherSizeBytes,
                cipherSha256 = cipherSha256.copyOf(),
                blobId = blobId,
                writerDeviceId = writerDeviceId.copyOf(),
                createdAtMs = createdAtMs,
                tombstone = 0,
                purgeAfterMs = null,
                manifestCbor = cbor,
                manifestHash = MessageDigest.getInstance("SHA-256").digest(cbor),
            )
        }
    }
}
