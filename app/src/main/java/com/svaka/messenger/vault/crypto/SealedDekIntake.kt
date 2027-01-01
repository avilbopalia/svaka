package com.svaka.messenger.vault.crypto

import com.google.crypto.tink.HybridEncrypt
import com.svaka.messenger.data.db.BlobReferenceEntity
import com.svaka.messenger.data.db.MlsCommitTransaction
import com.svaka.messenger.data.db.SealedDekEnvelopeEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.messaging.AppEnvelope
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException

/**
 * Algorithm F sealed DEK locked-intake (productmap §8.6 F, §8.3.10).
 *
 * Critical ordering guarantee:
 * 1. OpenMLS stages incoming MLS bytes (`stageProcessIncoming` — native ratchet NOT yet advanced).
 * 2. Every `VaultFileKey` / `AttachmentKey` DEK is sealed with `HybridEncrypt` in RAM **before**
 *    opening the Room write transaction (asymmetric crypto never runs while holding DB lock).
 *    File AAD for StreamingAead is stored in `sealed_dek_envelopes.aad_bytes`; HybridEncrypt AAD is
 *    `SHA-256("SVAKA/v1/dek-envelope-aad" || blobIdUtf8)` ([VaultCrypto.keyEnvelopeAad]) — two distinct contexts.
 * 3. Raw DEK arrays are zeroized in `finally` immediately after sealing.
 * 4. Only then does `MlsCommitTransaction` run: sealed DEKs + `blob_references` links (keyed by message
 *    `msgId`) + MLS CAS state + processed hashes commit in ONE SQL transaction, followed by
 *    `engine.commitStaged`. If sealing or SQL fails, `abortStaged` runs — ratchet never advances
 *    without sealed DEK persistence.
 */
class SealedDekIntake(
    private val database: SvakaDatabase,
    private val engine: MlsEngine,
    private val handle: MlsClientHandle,
    private val hybridEncryptProvider: () -> HybridEncrypt,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    data class IntakeReport(val storageVersion: Long, val sealedDekCount: Int)

    /** Pure sealing phase — runs OUTSIDE any SQL transaction; wipes all input `dekBytes` arrays. */
    fun sealKeysOutsideTransaction(keys: List<BlobKeyEnvelope>, nowMs: Long): List<SealedDekEnvelopeEntity> {
        val out = ArrayList<SealedDekEnvelopeEntity>(keys.size)
        try {
            val encryptor = try {
                hybridEncryptProvider()
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.DEK_SEAL_FAILED, "vault envelope public key unavailable", e)
            }
            for (k in keys) {
                val sealed = try {
                    VaultCrypto.sealDek(encryptor, k.blobId, k.dekBytes)
                } catch (e: Exception) {
                    throw ProtocolException(ErrorCode.DEK_SEAL_FAILED, "DEK sealing failed for ${k.blobId}", e)
                }
                out.add(
                    SealedDekEnvelopeEntity(
                        blobId = k.blobId,
                        sealedDek = sealed,
                        aadBytes = k.aadBytes.copyOf(),
                        sealedAtMs = nowMs,
                    ),
                )
            }
            return out
        } finally {
            for (k in keys) k.dekBytes.fill(0)
        }
    }

    fun processIncoming(
        groupId: ByteArray,
        conversationId: ByteArray,
        mlsMessageBytes: ByteArray,
        nowMs: Long = clock(),
    ): IntakeReport {
        val outcome = engine.stageProcessIncoming(handle, groupId, mlsMessageBytes, conversationId).getOrElse { e ->
            throw ProtocolException(ErrorCode.MLS_DECRYPT_AUTH_FAILED, "MLS decryption failed during key intake", e)
        }
        var txTokenHandled = false
        try {
            val keys = ArrayList<BlobKeyEnvelope>()
            val keyOwnerMsgIds = ArrayList<Pair<String, ByteArray>>()
            try {
                for (m in outcome.decodedAppMessages) {
                    val env = AppEnvelope.decode(m.plaintextBytes)
                    if (env.kind == AppEnvelopeKind.VAULT_FILE_KEY || env.kind == AppEnvelopeKind.FILE_KEY) {
                        val key = try {
                            BlobKeyEnvelope.decode(env.bodyBytes)
                        } catch (e: Exception) {
                            throw ProtocolException(ErrorCode.WIRE_MALFORMED, "malformed key envelope inside authenticated MLS", e)
                        }
                        keys.add(key)
                        keyOwnerMsgIds.add(key.blobId to env.msgId)
                    }
                }
            } catch (t: Throwable) {
                for (decoded in keys) decoded.dekBytes.fill(0)
                throw t
            }
            // Seal in RAM BEFORE DB write lock; wipes key.dekBytes immediately.
            val sealedRows = sealKeysOutsideTransaction(keys, nowMs)
            val tx = MlsCommitTransaction(
                database = database,
                engine = engine,
                handle = handle,
                clock = { nowMs },
                afterMessagesCommittedInTx = {
                    val vdao = database.vaultDao()
                    for (row in sealedRows) {
                        // INSERT OR IGNORE: immutable blob_id -> sealed DEK is never overwritten.
                        vdao.insertSealedDekIfAbsent(row)
                    }
                    for ((blobId, msgId) in keyOwnerMsgIds) {
                        vdao.insertBlobReferenceIfAbsent(
                            BlobReferenceEntity(
                                ownerKind = OWNER_MESSAGE_ATTACHMENT,
                                ownerId = msgId.copyOf(),
                                blobId = blobId,
                                createdAtMs = nowMs,
                            ),
                        )
                    }
                },
            )
            txTokenHandled = true
            val committed = tx.commitStagedMls(outcome, inputWireBytes = mlsMessageBytes)
            return IntakeReport(committed.meta.storageVersion, sealedRows.size)
        } finally {
            if (!txTokenHandled) runCatching { engine.abortStaged(handle, outcome.txToken) }
        }
    }

    companion object {
        /** `blob_references.owner_kind` value for chat message attachment links (2 reserved for vault manifests). */
        const val OWNER_MESSAGE_ATTACHMENT = 1
        const val OWNER_VAULT_MANIFEST = 2
    }
}
