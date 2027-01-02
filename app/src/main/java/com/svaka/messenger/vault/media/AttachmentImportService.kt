package com.svaka.messenger.vault.media

import com.google.crypto.tink.CleartextKeysetHandle
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.proto.AesGcmHkdfStreamingKey
import com.svaka.messenger.backup.PassphraseStreamingKeys
import com.svaka.messenger.data.db.SealedDekEnvelopeEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.messaging.AppEnvelope
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.messaging.FileMetaPayload
import com.svaka.messenger.messaging.MlsMessageCoordinator
import com.svaka.messenger.messaging.VoiceNoteMetaPayload
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.vault.crypto.BlobAAD
import com.svaka.messenger.vault.crypto.BlobKeyEnvelope
import com.svaka.messenger.vault.crypto.SealedDekIntake
import com.svaka.messenger.vault.crypto.VaultCrypto
import com.svaka.messenger.vault.storage.LocalBlobStore
import java.io.File
import java.io.FileInputStream
import java.io.InputStream

/** Imported encrypted attachment plus the raw DEK (caller must wipe after sending FILE_KEY). */
data class ImportedAttachment(
    val blobId: String,
    val dekBytes: ByteArray,
    val aadBytes: ByteArray,
    val cipherSha256: ByteArray,
    val cipherSizeBytes: Long,
    val plainSizeBytes: Long,
    val mimeType: String,
    val filename: String,
    /** Blob-reference owner recorded by [LocalBlobStore.commitPlaintext]; handed to the meta message. */
    val ownerKind: Int = SealedDekIntake.OWNER_MESSAGE_ATTACHMENT,
    val ownerId: ByteArray = ByteArray(16),
) {
    fun wipeDek() {
        dekBytes.fill(0)
    }
}

/**
 * SAF/file import → immutable `.svblob` with fresh random DEK (FF-11) and voice-note import
 * (FF-10). Seals the DEK to the local Vault Envelope public key before returning; the returned
 * raw DEK is wiped by the send helpers immediately after the `FILE_KEY` envelope is queued.
 */
class AttachmentImportService(
    private val store: LocalBlobStore,
    private val database: SvakaDatabase,
    private val localDeviceId: ByteArray,
    private val localPublicEncryptProvider: () -> HybridEncrypt,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    init {
        require(localDeviceId.size == 32) { "localDeviceId must be 32 bytes" }
    }

    fun importStream(
        source: InputStream,
        plainSizeBytes: Long,
        mimeType: String,
        filename: String,
        ownerKind: Int = SealedDekIntake.OWNER_MESSAGE_ATTACHMENT,
        ownerId: ByteArray = ByteArray(16),
    ): ImportedAttachment {
        require(plainSizeBytes > 0) { "plainSizeBytes must be positive (query SAF size first)" }
        val blobId = LocalBlobStore.newBlobId()
        val streamingKey = VaultCrypto.generateStreamingKey()
        var dek: ByteArray? = null
        try {
            val blob = store.commitPlaintext(
                blobId = blobId,
                source = source,
                plainSize = plainSizeBytes,
                mimeType = mimeType,
                streamingKey = streamingKey,
                ownerKind = ownerKind,
                ownerId = ownerId,
                creatorDeviceId = localDeviceId,
            )
            dek = extractStreamingKeyBytes(streamingKey)
            val aad = BlobAAD(blobId = blobId, creatorDeviceId = localDeviceId).encode()
            val sealed = VaultCrypto.sealDek(localPublicEncryptProvider(), blobId, dek)
            database.vaultDao().upsertSealedDek(
                SealedDekEnvelopeEntity(blobId, sealed, aad, clock()),
            )
            return ImportedAttachment(
                blobId = blobId,
                dekBytes = dek,
                aadBytes = aad,
                cipherSha256 = blob.cipherSha256.copyOf(),
                cipherSizeBytes = blob.sizeBytes,
                plainSizeBytes = plainSizeBytes,
                mimeType = mimeType,
                filename = filename,
                ownerKind = ownerKind,
                ownerId = ownerId.copyOf(),
            )
        } catch (e: Exception) {
            dek?.fill(0)
            throw if (e is ProtocolException) e else ProtocolException(ErrorCode.DEK_SEAL_FAILED, "attachment import failed", e)
        }
    }

    fun importFile(
        file: File,
        mimeType: String,
        filename: String,
        ownerKind: Int = SealedDekIntake.OWNER_MESSAGE_ATTACHMENT,
        ownerId: ByteArray = ByteArray(16),
    ): ImportedAttachment = FileInputStream(file).use { input ->
        importStream(input, file.length(), mimeType, filename, ownerKind, ownerId)
    }

    /** Sends `FILE_META` then `FILE_KEY`/`VOICE_NOTE_META` envelopes; always wipes the raw DEK. */
    fun sendViaCoordinator(
        coordinator: MlsMessageCoordinator,
        senderMemberId: ByteArray,
        groupId: ByteArray,
        conversationId: ByteArray,
        imported: ImportedAttachment,
        nowMs: Long = clock(),
    ): Pair<AppEnvelope, AppEnvelope> {
        try {
            val metaBody = FileMetaPayload(
                blobId = imported.blobId,
                filename = imported.filename,
                mimeType = imported.mimeType,
                plainSizeBytes = imported.plainSizeBytes,
                cipherSizeBytes = imported.cipherSizeBytes,
                cipherSha256 = imported.cipherSha256,
            ).encode()
            val metaEnv = coordinator.sendEnvelope(
                groupId = groupId,
                conversationId = conversationId,
                envelope = baseEnvelope(
                    conversationId, metaBody, AppEnvelopeKind.FILE_META, senderMemberId, coordinator,
                ),
                nowMs = nowMs,
            )
            relinkAttachmentOwner(imported, metaEnv.msgId, nowMs)
            val keyEnv = sendKeyEnvelope(coordinator, senderMemberId, groupId, conversationId, imported, nowMs)
            return metaEnv to keyEnv
        } finally {
            imported.wipeDek()
        }
    }

    fun sendVoiceNoteViaCoordinator(
        coordinator: MlsMessageCoordinator,
        senderMemberId: ByteArray,
        groupId: ByteArray,
        conversationId: ByteArray,
        imported: ImportedAttachment,
        durationMs: Long,
        nowMs: Long = clock(),
    ): Pair<AppEnvelope, AppEnvelope> {
        try {
            val metaBody = VoiceNoteMetaPayload(
                blobId = imported.blobId,
                durationMs = durationMs,
                mimeType = imported.mimeType,
                plainSizeBytes = imported.plainSizeBytes,
                cipherSizeBytes = imported.cipherSizeBytes,
                cipherSha256 = imported.cipherSha256,
                sampleRateHz = VoiceNoteMetaPayload.SAMPLE_RATE_HZ,
                channels = VoiceNoteMetaPayload.CHANNELS_MONO,
            ).encode()
            val metaEnv = coordinator.sendEnvelope(
                groupId = groupId,
                conversationId = conversationId,
                envelope = baseEnvelope(
                    conversationId, metaBody, AppEnvelopeKind.VOICE_NOTE_META, senderMemberId, coordinator,
                ),
                nowMs = nowMs,
            )
            relinkAttachmentOwner(imported, metaEnv.msgId, nowMs)
            val keyEnv = sendKeyEnvelope(coordinator, senderMemberId, groupId, conversationId, imported, nowMs)
            return metaEnv to keyEnv
        } finally {
            imported.wipeDek()
        }
    }

    /**
     * Moves the provisional import-time blob reference onto the visible meta message id so
     * Delete-for-me of that bubble releases the blob for reference-counted GC.
     */
    private fun relinkAttachmentOwner(imported: ImportedAttachment, metaMsgId: ByteArray, nowMs: Long) {
        if (imported.ownerKind != SealedDekIntake.OWNER_MESSAGE_ATTACHMENT) return
        runCatching {
            val vdao = database.vaultDao()
            vdao.deleteBlobReference(imported.ownerKind, imported.ownerId, imported.blobId)
            vdao.insertBlobReferenceIfAbsent(
                com.svaka.messenger.data.db.BlobReferenceEntity(
                    ownerKind = imported.ownerKind,
                    ownerId = metaMsgId.copyOf(),
                    blobId = imported.blobId,
                    createdAtMs = nowMs,
                ),
            )
        }
    }

    private fun sendKeyEnvelope(
        coordinator: MlsMessageCoordinator,
        senderMemberId: ByteArray,
        groupId: ByteArray,
        conversationId: ByteArray,
        imported: ImportedAttachment,
        nowMs: Long,
    ): AppEnvelope {
        val keyBody = BlobKeyEnvelope(
            blobId = imported.blobId,
            dekBytes = imported.dekBytes,
            aadBytes = imported.aadBytes,
            cipherSha256 = imported.cipherSha256,
            cipherSizeBytes = imported.cipherSizeBytes,
        ).encode()
        return coordinator.sendEnvelope(
            groupId = groupId,
            conversationId = conversationId,
            envelope = baseEnvelope(
                conversationId, keyBody, AppEnvelopeKind.FILE_KEY, senderMemberId, coordinator,
            ),
            nowMs = nowMs,
        )
    }

    private fun baseEnvelope(
        conversationId: ByteArray,
        body: ByteArray,
        kind: AppEnvelopeKind,
        senderMemberId: ByteArray,
        coordinator: MlsMessageCoordinator,
    ): AppEnvelope = AppEnvelope(
        msgId = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) },
        conversationId = conversationId,
        senderDeviceId = localDeviceId,
        senderMemberId = senderMemberId,
        lamportClock = coordinator.nextLamport(conversationId),
        replyToMsgId = null,
        expiresAtUnixMs = null,
        kind = kind,
        bodyBytes = body,
    )

    companion object {
        /** Extracts the raw 32-byte streaming DEK from a Tink `AES256_GCM_HKDF_4KB` keyset handle. */
        @Suppress("DEPRECATION")
        fun extractStreamingKeyBytes(handle: KeysetHandle): ByteArray {
            val keyset = CleartextKeysetHandle.getKeyset(handle)
            val keyData = keyset.getKey(0).keyData
            val streamKey = AesGcmHkdfStreamingKey.parseFrom(keyData.value)
            val raw = streamKey.keyValue.toByteArray()
            require(raw.size == 32) { "streaming DEK must be 32 bytes" }
            return raw
        }

        /** Rebuilds a StreamingAead handle from a raw DEK (playback/decrypt paths). */
        fun reconstructStreamingKey(dekBytes: ByteArray): KeysetHandle =
            PassphraseStreamingKeys.keysetFromRawKey(dekBytes)
    }
}
