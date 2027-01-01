package com.svaka.messenger.data.db

import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.ArtifactKind
import com.svaka.messenger.nativebridge.GroupMeta
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.StagedOutcome
import java.security.MessageDigest

class CasConflictException(val groupId: ByteArray, val expectedVersion: Long) :
    RuntimeException("CAS conflict for group ${groupId.toHex()} at storage_version=$expectedVersion")

class MissingCommitEnvelopeException(groupId: ByteArray, commitSeq: Long) :
    RuntimeException("commit $commitSeq for group ${groupId.toHex()} has no serialized envelope")

/** Test-only fault points. Production callers never pass a hook. */
interface CommitFaultHook {
    /** Called inside the SQL transaction after all SQL mutations and before Room commits. */
    fun afterSqlMutationsBeforeCommit() = Unit

    /** Called after Room's transaction has committed and before the Rust cache is published. */
    fun afterSqlCommitBeforeEngineCommit() = Unit
}

class SimulatedProcessCrashException : RuntimeException("simulated process death")

/** Metadata returned after an atomic MLS/SQL transaction; [engineResynced] is false unless cache reload was needed. */
data class CommittedMlsState(
    val meta: GroupMeta,
    val insertedMessageCount: Int = 0,
    val engineResynced: Boolean = false,
)

/**
 * TX_CommitStagedMls: commits a staged OpenMLS outcome and its derived rows in one Room
 * transaction. The engine cache is published only after Room commits. If publishing fails,
 * the DB row is authoritative and the engine is reloaded from that committed payload.
 */
class MlsCommitTransaction(
    private val database: SvakaDatabase,
    private val engine: MlsEngine,
    private val handle: MlsClientHandle,
    private val clock: () -> Long = System::currentTimeMillis,
    private val faultHook: CommitFaultHook? = null,
    private val preCommitVerifier: ((StagedOutcome) -> Unit)? = null,
    private val messageRowsProvider: ((StagedOutcome, Long) -> List<MessageEntity>)? = null,
    private val outboxRowsOverride: ((StagedOutcome, Long) -> List<OutboxEntity>)? = null,
    private val afterMessagesCommittedInTx: ((StagedOutcome) -> Unit)? = null,
) {
    fun commitStagedMls(
        outcome: StagedOutcome,
        inputWireBytes: ByteArray? = null,
    ): CommittedMlsState {
        validateOutcome(outcome)
        val groupId = outcome.groupId
        val conversationId = outcome.conversationId
        val txToken = outcome.txToken
        val hashes = collectProcessedHashes(outcome)
        var sqlCommitted = false
        var newVersion = 0L
        var committedPayload = ByteArray(0)
        var insertedMessages = 0

        try {
            database.runInTransaction {
                preCommitVerifier?.invoke(outcome)
                val dao = database.mlsDao()
                val current =
                    if (outcome.newGroup) {
                        null
                    } else {
                        dao.getGroupState(groupId) ?: throw CasConflictException(groupId, outcome.baseStorageVersion)
                    }
                val stateEncoding = encodingOf(outcome.statePayloadBytes)
                if (outcome.newGroup) {
                    if (outcome.baseStorageVersion != 0L || outcome.nextStorageVersion != 1L) {
                        throw IllegalArgumentException("new group must use baseStorageVersion=0, nextStorageVersion=1")
                    }
                    dao.insertInitialGroupState(
                        GroupStateEntity(
                            groupId = groupId,
                            conversationId = conversationId,
                            storageVersion = 1L,
                            epoch = outcome.nextEpoch.toLong(),
                            lastCommitSeq = outcome.commitSeqIfCommit ?: 0L,
                            lastCommitHash = outcome.commitHashIfCommit ?: ByteArray(32),
                            sequencerTerm = 0L,
                            stateEncoding = stateEncoding,
                            statePayload = outcome.statePayloadBytes,
                        ),
                    )
                    newVersion = 1L
                } else {
                    if (current!!.conversationId.toHex() != conversationId.toHex()) {
                        throw IllegalArgumentException("conversationId does not match the committed group row")
                    }
                    if (outcome.nextStorageVersion != outcome.baseStorageVersion + 1) {
                        throw IllegalArgumentException("nextStorageVersion must equal baseStorageVersion + 1")
                    }
                    // Report a stale token as a CAS conflict before checking the dependent epoch.
                    if (current.storageVersion != outcome.baseStorageVersion) {
                        throw CasConflictException(groupId, outcome.baseStorageVersion)
                    }
                    if (outcome.nextEpoch.toLong() < current.epoch) {
                        throw IllegalArgumentException("MLS epoch must not move backwards")
                    }
                    val changed =
                        dao.casUpdateGroupState(
                            groupId = groupId,
                            expectedVersion = outcome.baseStorageVersion,
                            newVersion = outcome.nextStorageVersion,
                            nextEpoch = outcome.nextEpoch.toLong(),
                            commitSeq = outcome.commitSeqIfCommit ?: current.lastCommitSeq,
                            commitHash = outcome.commitHashIfCommit ?: current.lastCommitHash,
                            stateEncoding = stateEncoding,
                            statePayload = outcome.statePayloadBytes,
                        )
                    if (changed != 1) throw CasConflictException(groupId, outcome.baseStorageVersion)
                    newVersion = outcome.nextStorageVersion
                }
                committedPayload = outcome.statePayloadBytes

                if (messageRowsProvider != null) {
                    val msgDao = database.messagingDao()
                    for (row in messageRowsProvider.invoke(outcome, clock())) {
                        val insertedId = msgDao.insertMessageIfAbsent(row)
                        if (insertedId != -1L) {
                            insertedMessages++
                            if (row.textBody != null && row.deletedMarker == 0) {
                                val hex = row.msgId.toHex()
                                msgDao.deleteFts(hex)
                                msgDao.insertFts(hex, row.textBody)
                            }
                        }
                    }
                }

                val commitSeq = outcome.commitSeqIfCommit
                val commitHash = outcome.commitHashIfCommit
                if (commitSeq != null) {
                    if (commitHash == null) {
                        throw IllegalArgumentException("commit outcome requires commitHashIfCommit")
                    }
                    val envelope =
                        outcome.selfCommitWireBytes ?: inputWireBytes
                            ?: throw MissingCommitEnvelopeException(groupId, commitSeq)
                    val previousHash = current?.lastCommitHash ?: ByteArray(32)
                    val epochFrom = current?.epoch ?: 0L
                    dao.insertCommitLogIfAbsent(
                        CommitLogEntity(
                            groupId = groupId,
                            commitSeq = commitSeq,
                            epochFrom = epochFrom,
                            previousCommitHash = previousHash,
                            commitHash = commitHash,
                            sequencerTerm = current?.sequencerTerm ?: 0L,
                            envelopeBytes = envelope,
                        ),
                    )
                }

                val now = clock()
                for (h in hashes) {
                    dao.insertProcessedHashIfAbsent(ProcessedMlsHashEntity(h, groupId, now))
                }

                // Outbox rows are keyed deterministically by artifact hash so re-processing an
                // outcome inside a retried SQL transaction can never duplicate pending sends.
                val customOutbox = outboxRowsOverride?.invoke(outcome, now)
                if (customOutbox != null) {
                    for (row in customOutbox) dao.insertOutboxIfAbsent(row)
                    afterMessagesCommittedInTx?.invoke(outcome)
                    faultHook?.afterSqlMutationsBeforeCommit()
                    return@runInTransaction
                }
                var outboxOrdinal = 0
                for (artifact in outcome.outboundArtifacts) {
                    val artifactHash = sha256(artifact.wireBytes)
                    val targets = if (artifact.kind == ArtifactKind.WELCOME) artifact.targetDeviceIds else emptyList()
                    val rows = if (targets.isEmpty()) listOf<ByteArray?>(null) else targets.map { it }
                    for (target in rows) {
                        val targetKind = if (target == null) 3 else 1
                        val outboxKeyMaterial =
                            sha256(
                                groupId + byteArrayOf(artifact.kind.wire.toByte()) +
                                    (target ?: ByteArray(0)) + artifactHash +
                                    outboxOrdinal.toInt().toBigEndianBytes(),
                            )
                        dao.insertOutboxIfAbsent(
                            OutboxEntity(
                                outboxId = outboxKeyMaterial.copyOfRange(0, 16),
                                targetDeliveryKey = outboxKeyMaterial.copyOfRange(16, 32),
                                targetGroupId = groupId,
                                targetKind = targetKind,
                                targetDeviceId = target,
                                outerEnvelopeBytes = artifact.wireBytes,
                                createdAtMs = now,
                            ),
                        )
                        outboxOrdinal++
                    }
                }

                afterMessagesCommittedInTx?.invoke(outcome)
                faultHook?.afterSqlMutationsBeforeCommit()
            }
            sqlCommitted = true

            // No suspension point exists between runInTransaction returning and this call.
            // The caller is already on mlsDispatcher and engine calls are synchronous.
            faultHook?.afterSqlCommitBeforeEngineCommit()

            val metaResult = engine.commitStaged(handle, txToken)
            if (metaResult.isSuccess) {
                val meta = metaResult.getOrThrow()
                if (meta.storageVersion != newVersion) {
                    throw IllegalStateException("engine published version ${meta.storageVersion}, DB committed $newVersion")
                }
                return CommittedMlsState(meta, insertedMessageCount = insertedMessages, engineResynced = false)
            }

            // SQL is authoritative. Drop stale native cache for this group and replay the committed payload.
            val reloaded = engine.reloadGroupFromStorage(handle, groupId, newVersion, committedPayload)
            return CommittedMlsState(
                reloaded.getOrElse { throw IllegalStateException("SQL committed but native cache reload failed", it) },
                insertedMessageCount = insertedMessages,
                engineResynced = true,
            )
        } finally {
            // Abort only when SQL definitely did not commit. On CancellationException or a simulated
            // process death after commit, the overlay must not be aborted because SQL is durable.
            if (!sqlCommitted) {
                runCatching { engine.abortStaged(handle, txToken) }
            }
        }
    }

    /** Rehydrates a fresh native client for one committed group after process restart. */
    fun reloadGroup(groupId: ByteArray): Result<GroupMeta> {
        val row =
            database.mlsDao().getGroupState(groupId)
                ?: return Result.failure(IllegalArgumentException("group not found"))
        return engine.reloadGroupFromStorage(handle, row.groupId, row.storageVersion, row.statePayload)
    }

    private fun validateOutcome(o: StagedOutcome) {
        require(o.groupId.size == 32) { "groupId must be 32 bytes" }
        require(o.conversationId.isNotEmpty() && o.conversationId.size <= 64) { "conversationId must be 1..64 bytes" }
        require(o.newGroup == (o.baseStorageVersion == 0L)) { "newGroup/baseStorageVersion mismatch" }
        require(o.nextStorageVersion == o.baseStorageVersion + 1) { "storage version must increment by exactly one" }
        require(o.statePayloadBytes.isNotEmpty() && o.statePayloadBytes.size <= 4 * 1024 * 1024) {
            "statePayloadBytes is empty or exceeds 4 MiB"
        }
        require(o.baseStorageVersion >= 0L) { "negative baseStorageVersion" }
    }

    private fun encodingOf(payload: ByteArray): Int =
        when {
            payload.startsWithAscii("SVK1") -> SvakaDatabase.STATE_ENCODING_FULL_SNAPSHOT
            payload.startsWithAscii("SVKD") -> SvakaDatabase.STATE_ENCODING_KV_DELTA
            else -> throw IllegalArgumentException("unknown MLS state payload encoding")
        }

    private fun collectProcessedHashes(o: StagedOutcome): List<ByteArray> {
        val seen = HashSet<String>()
        val out = ArrayList<ByteArray>()

        fun add(hash: ByteArray?) {
            if (hash == null || hash.size != 32) return
            if (seen.add(hash.toHex())) out += hash.copyOf()
        }
        add(o.selfCommitCiphertextHash)
        add(o.commitHashIfCommit)
        for (m in o.decodedAppMessages) add(m.mlsCiphertextHash)
        for (a in o.outboundArtifacts) {
            if (a.kind != ArtifactKind.WELCOME) add(sha256(a.wireBytes))
        }
        if (o.outboundArtifacts.isEmpty() && o.decodedAppMessages.isEmpty() && o.selfCommitCiphertextHash == null) {
            // Nothing was processed by OpenMLS (for example pure group creation with no wire input).
        }
        return out
    }
}

internal fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

private fun ByteArray.startsWithAscii(prefix: String): Boolean {
    if (size < prefix.length) return false
    for (i in prefix.indices) if (this[i] != prefix[i].code.toByte()) return false
    return true
}

private fun Int.toBigEndianBytes(): ByteArray =
    byteArrayOf((this ushr 24).toByte(), (this ushr 16).toByte(), (this ushr 8).toByte(), toByte())
