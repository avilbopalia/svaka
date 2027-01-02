package com.svaka.messenger.vault.media

import com.svaka.messenger.backup.BackupService
import com.svaka.messenger.data.db.SealedDekEnvelopeEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.messaging.VaultFileKeyBody
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.vault.crypto.BlobAAD

/**
 * Cross-device vault manifest/DEK intake (FF-11, W6):
 *
 * - Scope-vs-channel validation: `VAULT_MANIFEST` in a FAMILY conversation must carry a
 *   FAMILY manifest; in a SELF_SYNC conversation it must carry a PERSONAL manifest owned by
 *   this member. Anything else is dropped (personal manifests never leak into the family group,
 *   and foreign personal manifests are rejected).
 * - Conflict branches are preserved: a new version for an existing `fileId` with a different
 *   manifest hash is inserted with `parentVersionHash = previous head hash` instead of
 *   overwriting; no LWW clobber.
 * - `VAULT_FILE_KEY` carries only public-key sealed DEKs (zero raw DEK on disk) and is stored
 *   keyed by canonical `blob_id`.
 */
class VaultManifestSync(
    private val database: SvakaDatabase,
    private val localMemberId: () -> ByteArray,
    /** Called after a manifest/DEK was stored so UI/sync layers can refresh. */
    private val onStored: () -> Unit = {},
) {
    data class Outcome(val manifestStored: Boolean = false, val dekStored: Boolean = false, val conflictBranch: Boolean = false)

    fun handleIncoming(senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray): Outcome {
        // Only an ACTIVE roster device may write vault metadata.
        val senderActive = database.rosterDao().device(senderDeviceId)?.status == 1
        if (!senderActive) return Outcome()
        val senderMember = database.rosterDao().device(senderDeviceId)?.memberId
        val conv = database.mlsDao().conversation(conversationId) ?: return Outcome()
        val convType = runCatching { ConversationType.fromWire(conv.kind) }.getOrNull() ?: return Outcome()
        return when (kind) {
            AppEnvelopeKind.VAULT_MANIFEST -> storeManifest(bodyBytes, convType, senderMember)
            AppEnvelopeKind.VAULT_FILE_KEY -> storeFileKey(bodyBytes, convType)
            else -> Outcome()
        }.also { if (it.manifestStored || it.dekStored) runCatching { onStored() } }
    }

    private fun storeManifest(bodyBytes: ByteArray, convType: ConversationType, senderMember: ByteArray?): Outcome {
        val manifest = runCatching { BackupService.manifestFromCbor(bodyBytes) }.getOrNull() ?: return Outcome()
        when (convType) {
            ConversationType.FAMILY -> {
                if (manifest.scopeType != VaultImportService.SCOPE_FAMILY) return Outcome()
                val writerMember = database.rosterDao().device(manifest.writerDeviceId)?.memberId
                if (writerMember == null || database.rosterDao().device(manifest.writerDeviceId)?.status != 1) return Outcome()
            }
            ConversationType.SELF_SYNC -> {
                if (manifest.scopeType != VaultImportService.SCOPE_PERSONAL) return Outcome()
                val owner = manifest.scopeOwnerMemberId ?: return Outcome()
                if (!owner.contentEquals(localMemberId())) return Outcome()
                if (senderMember == null || !senderMember.contentEquals(localMemberId())) return Outcome()
                val writerMember = database.rosterDao().device(manifest.writerDeviceId)?.memberId
                if (writerMember == null || !writerMember.contentEquals(localMemberId())) return Outcome()
            }
            ConversationType.DIRECT -> return Outcome()
        }
        if (database.vaultDao().manifest(manifest.fileVersionId) != null) return Outcome()
        val existing = database.vaultDao().manifestVersions(manifest.fileId)
        val head = existing.maxByOrNull { it.createdAtMs }
        val conflict = head != null && !head.manifestHash.contentEquals(manifest.manifestHash)
        val row = if (conflict) manifest.copy(parentVersionHash = head!!.manifestHash) else manifest
        val inserted = runCatching { database.vaultDao().insertManifestIfAbsent(row) }.getOrDefault(-1L)
        return Outcome(manifestStored = inserted != -1L, conflictBranch = conflict)
    }

    private fun storeFileKey(bodyBytes: ByteArray, convType: ConversationType): Outcome {
        val body = runCatching { VaultFileKeyBody.decode(bodyBytes) }.getOrNull() ?: return Outcome()
        val aad = runCatching { BlobAAD.decode(body.aadBytes) }.getOrNull() ?: return Outcome()
        if (aad.blobId != body.blobId) return Outcome()
        // The manifest (if already synced) defines which scope owns the blob; DEK rows are
        // global by blob_id, so channel validation is enforced when a manifest exists.
        val manifest = database.vaultDao().allManifests().firstOrNull { it.blobId == body.blobId }
        if (manifest == null) return Outcome()
        val ok = when (convType) {
            ConversationType.FAMILY -> manifest.scopeType == VaultImportService.SCOPE_FAMILY
            ConversationType.SELF_SYNC -> manifest.scopeType == VaultImportService.SCOPE_PERSONAL
            ConversationType.DIRECT -> false
        }
        if (!ok) return Outcome()
        val now = System.currentTimeMillis()
        database.vaultDao().insertSealedDekIfAbsent(
            SealedDekEnvelopeEntity(body.blobId, body.sealedDek.copyOf(), body.aadBytes.copyOf(), now),
        )
        return Outcome(dekStored = true)
    }
}
