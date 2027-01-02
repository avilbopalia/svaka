package com.svaka.messenger.messaging

import com.svaka.messenger.data.db.CommittedMlsState
import com.svaka.messenger.data.db.LocalSendCounterEntity
import com.svaka.messenger.data.db.MessageEntity
import com.svaka.messenger.data.db.MessageReceiptEntity
import com.svaka.messenger.data.db.MlsCommitTransaction
import com.svaka.messenger.data.db.OutboxEntity
import com.svaka.messenger.data.db.RelayEnvelopeEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.ArtifactKind
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.nativebridge.StagedOutcome
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.MembershipPolicy
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.roster.SignedKeyPackage
import com.svaka.messenger.transport.RelayEnvelope
import com.svaka.messenger.vault.crypto.BlobKeyEnvelope
import com.svaka.messenger.vault.crypto.SealedDekIntake
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.bytesExact
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.text
import com.svaka.messenger.wire.uint
import java.security.MessageDigest
import java.security.SecureRandom

class MlsPolicyRejectedException(code: ErrorCode, detail: String) : RuntimeException("${code.symbol} $detail")

sealed interface MlsReceiveResult {
    data class Applied(val storageVersion: Long, val epoch: Long, val insertedMessageCount: Int) : MlsReceiveResult

    data object DuplicateSkipped : MlsReceiveResult

    data class DecryptFailed(val code: ErrorCode) : MlsReceiveResult

    data class PolicyRejected(val code: ErrorCode) : MlsReceiveResult
}

/**
 * Canonical `CHAT_SETTING` body `{1: key, 2: value, 3: version, 4: timestampMs}` for
 * settings self-sync (FF-15): receivers apply in (timestampMs, version) order per key and
 * never let an older setting overwrite a newer one.
 */
data class ChatSettingBody(
    val key: String,
    val value: String,
    val version: Long,
    val timestampMs: Long,
) {
    init {
        require(key.isNotBlank() && key.toByteArray(Charsets.UTF_8).size <= 64) { "setting key invalid" }
        require(value.toByteArray(Charsets.UTF_8).size <= 1024) { "setting value too large" }
        require(version >= 1 && timestampMs >= 0) { "setting version/timestamp invalid" }
    }

    fun encode(): ByteArray = CanonicalCbor.encode(
        CborMapBuilder().put(1, key).put(2, value).put(3, version).put(4, timestampMs).build(),
    )

    companion object {
        fun decode(bytes: ByteArray): ChatSettingBody {
            val map = decodeCanonicalMap(bytes)
            map.requireFields(setOf(1, 2, 3, 4))
            return try {
                ChatSettingBody(
                    key = map.text(1),
                    value = map.text(2),
                    version = map.uint(3).toLong(),
                    timestampMs = map.uint(4).toLong(),
                )
            } catch (e: Exception) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "CHAT_SETTING fields invalid: ${e.message}", e)
            }
        }
    }
}

/** Canonical `DELETE_TOMBSTONE` body `{1: targetMsgId}`. */
data class TombstoneBody(val targetMsgId: ByteArray) {
    fun encode(): ByteArray = CanonicalCbor.encode(CborMapBuilder().put(1, targetMsgId).build())

    companion object {
        fun decode(bytes: ByteArray): TombstoneBody {
            val map = decodeCanonicalMap(bytes)
            map.requireFields(setOf(1))
            return TombstoneBody(map.bytesExact(1, 16))
        }
    }
}

/**
 * Chat send/receive orchestration (Algorithm C + §8.3.6 envelopes + §6.3.3 outbox + FF-08/09/14).
 *
 * Must be called on a single thread (`mlsDispatcher`); no suspending calls between SQL commit
 * and `engine.commitStaged` (enforced by [MlsCommitTransaction]).
 */
class MlsMessageCoordinator(
    private val database: SvakaDatabase,
    private val engine: MlsEngine,
    private val handle: MlsClientHandle,
    private val localDeviceId: ByteArray,
    private val localMemberId: ByteArray,
    private val signTransport: (ByteArray) -> ByteArray,
    private val rosterView: () -> RosterStateView,
    private val clock: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
    /**
     * Optional sink for call-control envelopes (`CALL_SESSION`/`CALL_SIGNAL`) decoded from
     * incoming MLS messages; invoked after SQL commit with (senderDeviceId, kind, body,
     * conversationId). The calls layer (main process) owns admission/signalling policy.
     */
    private val onCallControl: ((senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray) -> Unit)? = null,
    /** Sink for incoming `CHAT_SETTING` bodies (settings self-sync); see [ChatSettingBody]. */
    private val onChatSetting: ((senderDeviceId: ByteArray, body: ChatSettingBody, conversationId: ByteArray) -> Unit)? = null,
    /** Sink for incoming vault sync envelopes (`VAULT_MANIFEST`/`VAULT_FILE_KEY`). */
    private val onVaultSync: ((senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray) -> Unit)? = null,
    /** Sink for authenticated incoming `HISTORY_BACKFILL` envelopes (sender device, conversation, body). */
    private val onHistoryBackfill: ((senderDeviceId: ByteArray, conversationId: ByteArray, bodyBytes: ByteArray) -> Unit)? = null,
    /**
     * Local Vault Envelope public-key encryptor used to seal incoming `FILE_KEY` DEKs before the
     * MLS commit transaction opens (Algorithm F ordering: asymmetric crypto never runs under the
     * DB write lock). Null disables sealed-DEK intake (key envelopes are still consumed, not shown).
     */
    private val localPublicEncryptProvider: (() -> com.google.crypto.tink.HybridEncrypt?)? = null,
    private val deletedMessageRecorder: (ByteArray) -> Unit = {},
) {
    /** Bounded LRU quarantine for deterministic auth-failed ciphertext hashes (E-3001). */
    private val rejectedQuarantine = object : LinkedHashMap<String, Long>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean = size > 1024
    }

    fun sendText(
        groupId: ByteArray,
        conversationId: ByteArray,
        text: String,
        nowMs: Long = clock(),
    ): AppEnvelope {
        val conv = database.mlsDao().conversation(conversationId)
        val expiresAt = conv?.disappearingSec?.takeIf { it > 0 }?.let { nowMs + it * 1000L }
        val lamport = nextLamport(conversationId)
        val env = AppEnvelope(
            msgId = ByteArray(16).also { random.nextBytes(it) },
            conversationId = conversationId,
            senderDeviceId = localDeviceId,
            senderMemberId = localMemberId,
            lamportClock = lamport,
            replyToMsgId = null,
            expiresAtUnixMs = expiresAt,
            kind = AppEnvelopeKind.TEXT,
            bodyBytes = text.toByteArray(Charsets.UTF_8),
        )
        return sendEnvelope(groupId, conversationId, env, nowMs)
    }

    fun sendEnvelope(
        groupId: ByteArray,
        conversationId: ByteArray,
        envelope: AppEnvelope,
        nowMs: Long = clock(),
    ): AppEnvelope {
        require(envelope.conversationId.contentEquals(conversationId)) { "envelope conversationId mismatch" }
        require(envelope.senderDeviceId.contentEquals(localDeviceId)) { "senderDeviceId must be local device" }
        val outcome = engine.stageOutgoingApplication(handle, groupId, envelope.encode(), conversationId).getOrElse {
            throw ProtocolException(ErrorCode.STORAGE_TX_ABORTED, "stageOutgoingApplication failed", it)
        }
        val groupKey = hexKey(groupId)
        pendingLocalOutgoing[groupKey] = envelope
        try {
            val tx = newCommitTx(clockMs = nowMs)
            tx.commitStagedMls(outcome)
        } finally {
            pendingLocalOutgoing.remove(groupKey)
        }
        return envelope
    }

    /**
     * Sends a `RECEIPT` envelope for a message received in any conversation. Per §8.3.6 privacy
     * rule, a Family-origin receipt is encrypted into `DIRECT(S, M)` (passed as [directGroupId] /
     * [directConversationId]), never into the Family MLS group.
     */
    fun sendReceipt(
        original: AppEnvelope,
        recipientDeviceId: ByteArray,
        receiptType: ReceiptType,
        targetGroupId: ByteArray,
        targetConversationId: ByteArray,
        nowMs: Long = clock(),
    ): AppEnvelope {
        val receiptBody = ReceiptBody(
            originalMsgId = original.msgId,
            originalConversationId = original.conversationId,
            recipientDeviceId = recipientDeviceId,
            receiptType = receiptType,
            receiptTimeMs = nowMs,
        ).encode()
        val env = AppEnvelope(
            msgId = ByteArray(16).also { random.nextBytes(it) },
            conversationId = targetConversationId,
            senderDeviceId = localDeviceId,
            senderMemberId = localMemberId,
            lamportClock = nextLamport(targetConversationId),
            replyToMsgId = original.msgId,
            expiresAtUnixMs = null,
            kind = AppEnvelopeKind.RECEIPT,
            bodyBytes = receiptBody,
        )
        return sendEnvelope(targetGroupId, targetConversationId, env, nowMs)
    }

    /**
     * Creates a solo (creator-only) MLS group for [conversationId] and commits it atomically.
     * Used by the live session manager for a fresh Family/SELF_SYNC conversation before any peer
     * leaf is added by a sequencer Add commit. The conversation row must already exist (FK).
     */
    fun createSoloGroup(groupId: ByteArray, conversationId: ByteArray, nowMs: Long = clock()): CommittedMlsState {
        require(groupId.size == 32) { "groupId must be 32 bytes" }
        require(conversationId.size == 16) { "conversationId must be 16 bytes" }
        val outcome = engine.stageCreateGroup(handle, groupId, emptyList(), conversationId).getOrElse {
            throw ProtocolException(ErrorCode.STORAGE_TX_ABORTED, "stageCreateGroup failed", it)
        }
        return newCommitTx(clockMs = nowMs).commitStagedMls(outcome)
    }

    /**
     * Sequencer Add: stages an MLS Add commit for [wrappers] (each `SignedKeyPackage` is
     * signature-verified here; only the inner TLS KeyPackage reaches the engine) and commits
     * atomically. `MlsCommitTransaction` persists the resulting COMMIT artifact (broadcast to
     * existing members) and WELCOME artifact (targeted to the added device) into the outbox.
     * Returns the committed state plus the welcome artifacts for transport delivery.
     */
    fun addDevices(
        groupId: ByteArray,
        conversationId: ByteArray,
        wrappers: List<SignedKeyPackage>,
    ): Pair<CommittedMlsState, List<com.svaka.messenger.nativebridge.OutboundMlsArtifact>> {
        require(wrappers.isNotEmpty() && wrappers.size <= 100) { "invalid add count" }
        for (wrapper in wrappers) {
            require(wrapper.verifySignature()) { "KeyPackage wrapper signature invalid" }
        }
        val outcome = engine.stageAddMembers(
            handle, groupId, wrappers.map { it.mlsKeyPackageTls.copyOf() }, wrappers.map { it.deviceId.copyOf() }, conversationId,
        ).getOrElse {
            throw ProtocolException(ErrorCode.STORAGE_TX_ABORTED, "stageAddMembers failed", it)
        }
        val committed = newCommitTx().commitStagedMls(outcome)
        return committed to outcome.outboundArtifacts.filter { it.kind == ArtifactKind.WELCOME }
    }

    /**
     * Joiner-side Welcome intake: stages the Welcome from the sequencer and commits it
     * atomically (`TX_JoinFromWelcome` semantics — the conversation row must already exist and
     * its signed descriptor must name [conversationId] and this device's group).
     */
    fun joinFromWelcome(welcomeBytes: ByteArray, conversationId: ByteArray): CommittedMlsState {
        require(welcomeBytes.isNotEmpty() && welcomeBytes.size <= 256 * 1024) { "welcome size invalid" }
        val outcome = engine.stageJoinFromWelcome(handle, welcomeBytes, conversationId).getOrElse {
            throw ProtocolException(ErrorCode.STORAGE_TX_ABORTED, "stageJoinFromWelcome failed", it)
        }
        return newCommitTx().commitStagedMls(outcome)
    }

    /** Removes devices from a group and commits the removal (sequencer path). */
    fun removeDevices(
        groupId: ByteArray,
        conversationId: ByteArray,
        deviceIds: List<ByteArray>,
        nowMs: Long = clock(),
    ): CommittedMlsState {
        require(deviceIds.isNotEmpty())
        val outcome = engine.stageRemoveDevices(handle, groupId, deviceIds, conversationId).getOrElse {
            throw ProtocolException(ErrorCode.STORAGE_TX_ABORTED, "stageRemoveDevices failed", it)
        }
        return newCommitTx(clockMs = nowMs).commitStagedMls(outcome)
    }

    fun sendChatSetting(
        groupId: ByteArray,
        conversationId: ByteArray,
        setting: ChatSettingBody,
        nowMs: Long = clock(),
    ): AppEnvelope {
        val env = AppEnvelope(
            msgId = ByteArray(16).also { random.nextBytes(it) },
            conversationId = conversationId,
            senderDeviceId = localDeviceId,
            senderMemberId = localMemberId,
            lamportClock = nextLamport(conversationId),
            replyToMsgId = null,
            expiresAtUnixMs = null,
            kind = AppEnvelopeKind.CHAT_SETTING,
            bodyBytes = setting.encode(),
        )
        return sendEnvelope(groupId, conversationId, env, nowMs)
    }

    /** Sends a vault manifest (canonical `manifestCbor`) over the scope's MLS group. */
    fun sendVaultManifest(groupId: ByteArray, conversationId: ByteArray, manifestCbor: ByteArray, nowMs: Long = clock()): AppEnvelope {
        require(manifestCbor.isNotEmpty() && manifestCbor.size <= AppEnvelopeKind.VAULT_MANIFEST.maxBodyBytes) {
            "manifest size invalid"
        }
        val env = AppEnvelope(
            msgId = ByteArray(16).also { random.nextBytes(it) },
            conversationId = conversationId,
            senderDeviceId = localDeviceId,
            senderMemberId = localMemberId,
            lamportClock = nextLamport(conversationId),
            replyToMsgId = null,
            expiresAtUnixMs = null,
            kind = AppEnvelopeKind.VAULT_MANIFEST,
            bodyBytes = manifestCbor.copyOf(),
        )
        return sendEnvelope(groupId, conversationId, env, nowMs)
    }

    /** Sends a public-key sealed vault DEK (`VaultFileKeyBody`) over the scope's MLS group. */
    fun sendVaultFileKey(
        groupId: ByteArray,
        conversationId: ByteArray,
        blobId: String,
        sealedDek: ByteArray,
        aadBytes: ByteArray,
        nowMs: Long = clock(),
    ): AppEnvelope {
        val body = VaultFileKeyBody(blobId, sealedDek, aadBytes).encode()
        val env = AppEnvelope(
            msgId = ByteArray(16).also { random.nextBytes(it) },
            conversationId = conversationId,
            senderDeviceId = localDeviceId,
            senderMemberId = localMemberId,
            lamportClock = nextLamport(conversationId),
            replyToMsgId = null,
            expiresAtUnixMs = null,
            kind = AppEnvelopeKind.VAULT_FILE_KEY,
            bodyBytes = body,
        )
        return sendEnvelope(groupId, conversationId, env, nowMs)
    }

    /**
     * Opt-in history backfill sender: chunks [records] into `HISTORY_BACKFILL` envelopes
     * (<=50 records each) carrying original `msgId` metadata. Returns envelope count sent.
     */
    fun sendHistoryBackfill(
        groupId: ByteArray,
        conversationId: ByteArray,
        records: List<MessageEntity>,
        chunkSize: Int = 20,
        nowMs: Long = clock(),
    ): Int {
        if (records.isEmpty()) return 0
        val requestId = ByteArray(16).also { random.nextBytes(it) }
        val bodies = HistoryBackfillBody.chunk(requestId, records.map { recordForBackfill(it) }, chunkSize)
        for (body in bodies) {
            val env = AppEnvelope(
                msgId = ByteArray(16).also { random.nextBytes(it) },
                conversationId = conversationId,
                senderDeviceId = localDeviceId,
                senderMemberId = localMemberId,
                lamportClock = nextLamport(conversationId),
                replyToMsgId = null,
                expiresAtUnixMs = null,
                kind = AppEnvelopeKind.HISTORY_BACKFILL,
                bodyBytes = body.encode(),
            )
            sendEnvelope(groupId, conversationId, env, nowMs)
        }
        return bodies.size
    }

    private fun recordForBackfill(m: MessageEntity) = HistoryRecord(
        msgId = m.msgId,
        kind = m.kind,
        lamport = m.lamport,
        localReceivedAtMs = m.localReceivedAtMs,
        textBody = m.textBody,
        payloadCbor = m.payloadCbor,
    )

    /** Sends a best-effort `DELETE_TOMBSTONE` (FF-09) for [targetMsgId] in its own conversation. */
    fun sendTombstone(
        groupId: ByteArray,
        conversationId: ByteArray,
        targetMsgId: ByteArray,
        nowMs: Long = clock(),
    ): AppEnvelope {
        require(targetMsgId.size == 16) { "targetMsgId must be 16 bytes" }
        val env = AppEnvelope(
            msgId = ByteArray(16).also { random.nextBytes(it) },
            conversationId = conversationId,
            senderDeviceId = localDeviceId,
            senderMemberId = localMemberId,
            lamportClock = nextLamport(conversationId),
            replyToMsgId = targetMsgId,
            expiresAtUnixMs = null,
            kind = AppEnvelopeKind.DELETE_TOMBSTONE,
            bodyBytes = TombstoneBody(targetMsgId).encode(),
        )
        return sendEnvelope(groupId, conversationId, env, nowMs)
    }

    fun receiveMlsBytes(
        groupId: ByteArray,
        conversationId: ByteArray,
        mlsMessageBytes: ByteArray,
        authenticatedOriginDeviceId: ByteArray?,
        verifiedAuthorizationDeviceIds: List<ByteArray> = emptyList(),
        isLocallyOriginated: Boolean = false,
        nowMs: Long = clock(),
    ): MlsReceiveResult {
        val cipherHash = sha256(mlsMessageBytes)
        val quarantineKey = hexOf(groupId) + ":" + hexOf(cipherHash)
        synchronized(rejectedQuarantine) {
            if (rejectedQuarantine.containsKey(quarantineKey)) return MlsReceiveResult.DuplicateSkipped
        }
        if (database.mlsDao().processedCount(cipherHash) > 0) return MlsReceiveResult.DuplicateSkipped

        val stagedResult = engine.stageProcessIncoming(handle, groupId, mlsMessageBytes, conversationId)
        if (stagedResult.isFailure) {
            synchronized(rejectedQuarantine) { rejectedQuarantine[quarantineKey] = nowMs }
            return MlsReceiveResult.DecryptFailed(ErrorCode.MLS_DECRYPT_AUTH_FAILED)
        }
        val outcome = stagedResult.getOrThrow()
        // Seal incoming FILE_KEY DEKs in RAM before opening the SQL write transaction.
        val sealedKeys = sealIncomingFileKeys(outcome, nowMs)
        return try {
            val tx = newCommitTx(
                clockMs = nowMs,
                preVerify = { o ->
                    verifyIncomingPolicy(
                        o, conversationId, authenticatedOriginDeviceId,
                        verifiedAuthorizationDeviceIds, isLocallyOriginated,
                    )
                },
                sealedIncomingKeys = sealedKeys,
            )
            val committed = tx.commitStagedMls(outcome, inputWireBytes = mlsMessageBytes)
            val current = database.mlsDao().getGroupState(groupId)
            MlsReceiveResult.Applied(
                storageVersion = committed.meta.storageVersion,
                epoch = current?.epoch ?: committed.meta.epoch.toLong(),
                insertedMessageCount = committed.insertedMessageCount,
            )
        } catch (e: MlsPolicyRejectedException) {
            MlsReceiveResult.PolicyRejected(extractErrorCode(e.message))
        } catch (e: Exception) {
            MlsReceiveResult.DecryptFailed(ErrorCode.STORAGE_TX_ABORTED)
        }
    }

    /** Disappearing message timer sweep (Algorithm H): purges content AND removes FTS rows. */
    fun sweepExpiredMessages(nowMs: Long = clock(), batchSize: Int = 500): Int {
        require(batchSize in 1..1000)
        var total = 0
        while (true) {
            val batchCount = database.runInTransaction<Int> {
                val rows = database.messagingDao().expiredMessages(nowMs, batchSize)
                for (row in rows) {
                    database.messagingDao().purgeMessageContent(row.msgId, DeliveryState.PURGED.wire, EXPIRED_DELETED_MARKER)
                    database.messagingDao().deleteFts(hexOf(row.msgId))
                }
                rows.size
            }
            total += batchCount
            if (batchCount < batchSize) break
        }
        return total
    }

    /** FTS search with strict token quoting (FTS operators in user input are neutralized). */
    fun searchText(userQuery: String, limit: Int = 50): List<MessageEntity> {
        require(limit in 1..500)
        val match = ftsMatchQuery(userQuery) ?: return emptyList()
        val ids = database.messagingDao().searchFts(match, limit)
        return ids.mapNotNull { hexToBytes(it) }.mapNotNull { database.messagingDao().message(it) }
            .filter { it.deletedMarker == 0 && it.textBody != null }
    }

    fun buildOutboxDispatcher(
        send: (OutboxEntity) -> com.svaka.messenger.messaging.OutboxSendOutcome,
        lifetimeDays: Int = 14,
    ): OutboxDispatcher = OutboxDispatcher(
        dao = database.messagingDao(),
        send = send,
        msgIdForOutbox = { row -> if (row.targetKind == OutboxTargetKind.RELAY_GROUP_FANOUT) row.outboxId else null },
        lifetimeDays = lifetimeDays,
    )

    // ------------------------------------------------------------------
    // Internals (called on mlsDispatcher inside MlsCommitTransaction)
    // ------------------------------------------------------------------

    private fun newCommitTx(
        clockMs: Long? = null,
        preVerify: ((StagedOutcome) -> Unit)? = null,
        sealedIncomingKeys: List<SealedIncomingKey> = emptyList(),
    ) = MlsCommitTransaction(
        database = database,
        engine = engine,
        handle = handle,
        clock = { clockMs ?: clock() },
        preCommitVerifier = preVerify,
        messageRowsProvider = { outcome, now -> buildMessageRows(outcome, now) },
        outboxRowsOverride = { outcome, now -> buildOutboxAndRelayRows(outcome, now) },
        afterMessagesCommittedInTx = { outcome ->
            applyControlEnvelopes(outcome)
            persistSealedIncomingKeys(sealedIncomingKeys)
        },
    )

    /** A `FILE_KEY` DEK sealed in RAM before the SQL transaction opened, tied to its envelope id. */
    private data class SealedIncomingKey(
        val msgId: ByteArray,
        val row: com.svaka.messenger.data.db.SealedDekEnvelopeEntity,
    )

    /**
     * Seals every incoming `FILE_KEY` DEK to the local Vault Envelope public key outside any SQL
     * transaction and zeroizes the raw DEK arrays immediately. Returns the rows to persist
     * atomically with the MLS commit.
     */
    private fun sealIncomingFileKeys(outcome: StagedOutcome, nowMs: Long): List<SealedIncomingKey> {
        val provider = localPublicEncryptProvider ?: return emptyList()
        val keys = ArrayList<Pair<AppEnvelope, BlobKeyEnvelope>>()
        for (m in outcome.decodedAppMessages) {
            val env = parseInnerSafely(m.plaintextBytes) ?: continue
            if (env.kind != AppEnvelopeKind.FILE_KEY) continue
            val key = try {
                BlobKeyEnvelope.decode(env.bodyBytes)
            } catch (_: Exception) {
                continue
            }
            keys.add(env to key)
        }
        if (keys.isEmpty()) return emptyList()
        try {
            val encryptor = try {
                provider() ?: return emptyList()
            } catch (_: Exception) {
                return emptyList()
            }
            val out = ArrayList<SealedIncomingKey>(keys.size)
            for ((env, key) in keys) {
                val sealed = try {
                    com.svaka.messenger.vault.crypto.VaultCrypto.sealDek(encryptor, key.blobId, key.dekBytes)
                } catch (_: Exception) {
                    continue
                }
                out.add(
                    SealedIncomingKey(
                        msgId = env.msgId,
                        row = com.svaka.messenger.data.db.SealedDekEnvelopeEntity(
                            blobId = key.blobId,
                            sealedDek = sealed,
                            aadBytes = key.aadBytes.copyOf(),
                            sealedAtMs = nowMs,
                        ),
                    ),
                )
            }
            return out
        } finally {
            for ((_, key) in keys) key.wipeDek()
        }
    }

    private fun persistSealedIncomingKeys(rows: List<SealedIncomingKey>) {
        if (rows.isEmpty()) return
        val vdao = database.vaultDao()
        for (k in rows) {
            // Immutable blob_id -> sealed DEK is never overwritten.
            vdao.insertSealedDekIfAbsent(k.row)
            vdao.insertBlobReferenceIfAbsent(
                com.svaka.messenger.data.db.BlobReferenceEntity(
                    ownerKind = com.svaka.messenger.vault.crypto.SealedDekIntake.OWNER_MESSAGE_ATTACHMENT,
                    ownerId = k.msgId,
                    blobId = k.row.blobId,
                    createdAtMs = k.row.sealedAtMs,
                ),
            )
        }
    }

    private fun buildMessageRows(outcome: StagedOutcome, nowMs: Long): List<MessageEntity> {
        val out = ArrayList<MessageEntity>()
        // Locally originated outgoing application envelope (parsed from our own plaintext? Outgoing
        // outcomes carry no decodedAppMessages — they are handled by caller via insertLocalOutgoingRow).
        for (m in outcome.decodedAppMessages) {
            val env = parseInnerSafely(m.plaintextBytes) ?: continue
            if (env.msgId.contentEquals(ByteArray(16))) continue
            if (env.kind !in VISIBLE_KINDS) continue
            val decision = DecryptedMessageGate.decide(env, nowMs, database.messagingDao().message(env.msgId) != null)
            if (!decision.insertVisibleMessage) continue
            out.add(env.toMessageEntity(nowMs, isOutgoing = false, deliveryState = DeliveryState.DELIVERED.wire))
        }
        return out
    }

    private fun buildOutboxAndRelayRows(outcome: StagedOutcome, nowMs: Long): List<OutboxEntity> {
        val msgDao = database.messagingDao()
        val nowSec = nowMs / 1000L
        val rows = ArrayList<OutboxEntity>()
        // Include locally sent application message row (inserted via send path hook below).
        for (artifact in outcome.outboundArtifacts) {
            if (artifact.kind == ArtifactKind.APPLICATION) {
                val localEnv = pendingLocalOutgoing.remove(hexKey(outcome.groupId))
                // One group-fanout outbox item keyed by msgId so dispatcher tracks its state.
                if (localEnv != null) {
                    val (groupTag, seq) = allocateGroupSequence(outcome.groupId, outcome.nextEpoch.toLong())
                    val relay = RelayEnvelope.createWithSigner(
                        groupTag = groupTag, originDeviceId = localDeviceId, originSeq = seq,
                        expiryUnixSec = minOf(nowSec + RelayEnvelope.MAX_RELAY_TTL_SEC, (localEnv.expiresAtUnixMs ?: Long.MAX_VALUE) / 1000L)
                            .let { if (it <= nowSec) nowSec + 60 else it },
                        mlsCiphertextBytes = artifact.wireBytes,
                        sign = signTransport,
                    )
                    val wire = relay.encode()
                    val relayEntity = RelayEnvelopeEntity(
                        envelopeHash = relay.envelopeHash(), groupTag = groupTag, originDeviceId = localDeviceId,
                        originSeq = seq, expiryUnixSec = relay.clampedExpiryUnixSec(nowSec), cachedAtMs = nowMs,
                        outerWireBytes = wire, isRelayCopy = 0, acked = 0,
                    )
                    msgDao.insertRelayEnvelopeIfAbsent(relayEntity)
                    // Insert our own outgoing message row inside the same TX. Control-only kinds
                    // (e.g. FILE_KEY) travel through the outbox but never become visible rows.
                    if (localEnv.kind in VISIBLE_KINDS) {
                        msgDao.insertMessageIfAbsent(
                            localEnv.toMessageEntity(nowMs, isOutgoing = true, deliveryState = DeliveryState.QUEUED_LOCAL.wire),
                        )
                    }
                    database.messagingDao().let { m ->
                        if (localEnv.kind == AppEnvelopeKind.TEXT) {
                            val txt = localEnv.textBody()
                            m.deleteFts(hexOf(localEnv.msgId))
                            m.insertFts(hexOf(localEnv.msgId), txt)
                        }
                    }
                    rows.add(
                        OutboxEntity(
                            outboxId = localEnv.msgId.copyOf(),
                            targetDeliveryKey = groupTag,
                            targetGroupId = outcome.groupId,
                            targetKind = OutboxTargetKind.RELAY_GROUP_FANOUT,
                            targetDeviceId = null,
                            outerEnvelopeBytes = wire,
                            createdAtMs = nowMs,
                            nextAttemptAtMs = nowMs,
                        ),
                    )
                }
            } else {
                // Control artifacts (COMMIT / WELCOME / PROPOSAL): direct to target devices or relay fanout.
                val targets: List<ByteArray?> = if (artifact.kind == ArtifactKind.WELCOME && artifact.targetDeviceIds.isNotEmpty()) {
                    artifact.targetDeviceIds.map { it }
                } else {
                    listOf<ByteArray?>(null)
                }
                for (target in targets) {
                    val (groupTag, seq) = allocateGroupSequence(outcome.groupId, outcome.nextEpoch.toLong())
                    val relay = RelayEnvelope.createWithSigner(
                        groupTag = groupTag, originDeviceId = localDeviceId, originSeq = seq,
                        expiryUnixSec = nowSec + RelayEnvelope.MAX_RELAY_TTL_SEC,
                        mlsCiphertextBytes = artifact.wireBytes,
                        sign = signTransport,
                    )
                    val key = sha256(artifact.wireBytes + (target ?: groupTag) + byteArrayOf(seq.toByte()))
                    rows.add(
                        OutboxEntity(
                            outboxId = key.copyOfRange(0, 16),
                            targetDeliveryKey = target ?: groupTag,
                            targetGroupId = outcome.groupId,
                            targetKind = if (target != null) OutboxTargetKind.DIRECT_DEVICE else OutboxTargetKind.RELAY_GROUP_FANOUT,
                            targetDeviceId = target,
                            outerEnvelopeBytes = relay.encode(),
                            createdAtMs = nowMs,
                            nextAttemptAtMs = nowMs,
                        ),
                    )
                }
            }
        }
        return rows
    }

    /** Records our outgoing envelope for [buildOutboxAndRelayRows] to insert atomically. */
    private val pendingLocalOutgoing = HashMap<String, AppEnvelope>()

    private fun allocateGroupSequence(groupId: ByteArray, epoch: Long): Pair<ByteArray, Long> {
        val dao = database.messagingDao()
        var counter = dao.activeSendCounter(groupId)
        if (counter == null) {
            val tag = ByteArray(16).also { random.nextBytes(it) }
            counter = LocalSendCounterEntity(tag, groupId, 0L, epoch, null)
            dao.upsertSendCounter(counter)
        }
        val nextSeq = counter!!.lastOriginSeq + 1
        dao.upsertSendCounter(counter.copy(lastOriginSeq = nextSeq))
        return counter.groupTag to nextSeq
    }

    private fun verifyIncomingPolicy(
        outcome: StagedOutcome,
        conversationId: ByteArray,
        originDeviceId: ByteArray?,
        verifiedAuthIds: List<ByteArray>,
        isLocallyOriginated: Boolean,
    ) {
        // Inner sender binding checks first: OpenMLS leaf deviceId must match envelope claim and roster.
        for (m in outcome.decodedAppMessages) {
            val env = try {
                AppEnvelope.decode(m.plaintextBytes)
            } catch (e: ProtocolException) {
                // Malformed inner payload after valid MLS decrypt: commit ratchet, skip visible insert.
                continue
            }
            if (!env.senderDeviceId.contentEquals(m.senderDeviceId)) {
                throw MlsPolicyRejectedException(ErrorCode.MLS_POLICY_REJECTED, "inner senderDeviceId != MLS leaf deviceId")
            }
            if (!env.conversationId.contentEquals(conversationId)) {
                throw MlsPolicyRejectedException(ErrorCode.MLS_POLICY_REJECTED, "inner conversationId mismatch")
            }
            val rosterDev = rosterView().device(env.senderDeviceId)
            if (rosterDev == null || !rosterDev.memberId.contentEquals(env.senderMemberId)) {
                throw MlsPolicyRejectedException(ErrorCode.MLS_POLICY_REJECTED, "inner senderMemberId not bound to device in roster")
            }
            if (rosterDev.status != com.svaka.messenger.roster.DeviceStatus.ACTIVE) {
                throw MlsPolicyRejectedException(ErrorCode.MLS_POLICY_REJECTED, "sender device is not active")
            }
        }

        if (outcome.commitSeqIfCommit == null || outcome.newGroup) return
        // Commit chain linkage: commitSeq must advance from committed head.
        val current = database.mlsDao().getGroupState(outcome.groupId)
        if (current != null && outcome.commitSeqIfCommit!! <= current.lastCommitSeq && !isLocallyOriginated) {
            throw MlsPolicyRejectedException(ErrorCode.MLS_COMMIT_CHAIN_MISMATCH, "commitSeq ${outcome.commitSeqIfCommit} <= last ${current.lastCommitSeq}")
        }

        val conv = database.mlsDao().conversation(conversationId)
            ?: throw MlsPolicyRejectedException(ErrorCode.MLS_POLICY_REJECTED, "conversation missing")
        val scope = when (ConversationType.fromWire(conv.kind)) {
            ConversationType.FAMILY -> com.svaka.messenger.roster.ConversationScope(ConversationType.FAMILY)
            ConversationType.DIRECT -> {
                val a = conv.memberA ?: error("memberA null")
                val b = conv.memberB ?: error("memberB null")
                com.svaka.messenger.roster.ConversationScope(ConversationType.DIRECT, memberA = a, memberB = b)
            }
            ConversationType.SELF_SYNC -> com.svaka.messenger.roster.ConversationScope(
                ConversationType.SELF_SYNC, selfSyncOwnerMemberId = conv.selfSyncOwner ?: error("owner null"),
            )
        }
        val signer = originDeviceId ?: localDeviceId
        val verdict = MembershipPolicy.evaluateMembershipDiff(
            scope = scope,
            beforeDeviceIds = outcome.beforeDeviceIds,
            afterDeviceIds = outcome.afterDeviceIds,
            commitSignerDeviceId = signer,
            state = rosterView(),
            authorizationsVerified = verifiedAuthIds,
        )
        if (verdict is AuthorityVerdict.Denied) {
            throw MlsPolicyRejectedException(verdict.code, verdict.detail)
        }
    }

    private fun applyControlEnvelopes(outcome: StagedOutcome) {
        val msgDao = database.messagingDao()
        for (m in outcome.decodedAppMessages) {
            val env = parseInnerSafely(m.plaintextBytes) ?: continue
            when (env.kind) {
                AppEnvelopeKind.RECEIPT -> {
                    val receipt = try {
                        ReceiptBody.decode(env.bodyBytes)
                    } catch (_: Exception) {
                        continue
                    }
                    val localMsg = msgDao.message(receipt.originalMsgId) ?: continue
                    if (localMsg.isOutgoing != 1) continue
                    if (!localMsg.conversationId.contentEquals(receipt.originalConversationId)) continue
                    if (!env.senderDeviceId.contentEquals(receipt.recipientDeviceId)) continue
                    val conv = database.mlsDao().conversation(localMsg.conversationId)
                    val readEnabled = (conv?.readReceiptsEnabled ?: 0) == 1
                    val senderOwner = rosterView().device(receipt.recipientDeviceId)?.memberId
                    val ownDeviceAck = senderOwner != null && senderOwner.contentEquals(localMemberId)
                    val bodyOk = ReceiptRouting.shouldApply(
                        localMessageExists = true,
                        isOutgoing = true,
                        type = receipt.receiptType,
                        readReceiptsEnabled = readEnabled,
                    )
                    if (!bodyOk) continue
                    msgDao.insertReceiptIfAbsent(
                        MessageReceiptEntity(
                            msgId = receipt.originalMsgId,
                            recipientDeviceId = receipt.recipientDeviceId,
                            recipientMemberId = senderOwner ?: ByteArray(16),
                            receiptType = receipt.receiptType.wire,
                            receivedAtMs = receipt.receiptTimeMs,
                        ),
                    )
                    val cur = DeliveryState.fromWire(localMsg.deliveryState)
                    val event = when (receipt.receiptType) {
                        ReceiptType.DELIVERED -> OutboxEvent.DeliveryAckVerified(countsTowardDelivery = !ownDeviceAck)
                        ReceiptType.READ -> OutboxEvent.ReadAckVerified(readReceiptsEnabled = readEnabled && !ownDeviceAck)
                    }
                    val next = OutboxStateMachine.reduce(cur, event)
                    if (next.changed) msgDao.setDeliveryState(localMsg.msgId, next.state.wire)
                }

                AppEnvelopeKind.DELETE_TOMBSTONE -> {
                    val tomb = try {
                        TombstoneBody.decode(env.bodyBytes)
                    } catch (_: Exception) {
                        continue
                    }
                    val target = msgDao.message(tomb.targetMsgId) ?: continue
                    // Only the original sender's device/member can tombstone its own message here.
                    if (!target.senderMemberId.contentEquals(env.senderMemberId)) continue
                    if (!target.conversationId.contentEquals(env.conversationId)) continue
                    // Clean removal (no "Message deleted" marker bubble left behind): drop the row,
                    // its FTS entry, companion legacy key rows, and message-attachment blob links.
                    deleteMessageCompletely(database, target.msgId)
                    deletedMessageRecorder(target.msgId)
                }

                AppEnvelopeKind.CALL_SESSION, AppEnvelopeKind.CALL_SIGNAL -> {
                    onCallControl?.invoke(
                        env.senderDeviceId,
                        env.kind,
                        env.bodyBytes.copyOf(),
                        env.conversationId,
                    )
                }

                AppEnvelopeKind.CHAT_SETTING -> {
                    val setting = try {
                        ChatSettingBody.decode(env.bodyBytes)
                    } catch (_: Exception) {
                        null
                    }
                    if (setting != null) {
                        onChatSetting?.invoke(env.senderDeviceId, setting, env.conversationId)
                    }
                }

                AppEnvelopeKind.VAULT_MANIFEST, AppEnvelopeKind.VAULT_FILE_KEY -> {
                    onVaultSync?.invoke(env.senderDeviceId, env.kind, env.bodyBytes.copyOf(), env.conversationId)
                }

                AppEnvelopeKind.HISTORY_BACKFILL -> {
                    onHistoryBackfill?.invoke(env.senderDeviceId, env.conversationId, env.bodyBytes.copyOf())
                }

                else -> Unit
            }
        }
    }

    /** Public alias kept for callers naming chat-specific send explicitly. */
    fun sendChatEnvelope(groupId: ByteArray, conversationId: ByteArray, env: AppEnvelope, nowMs: Long = clock()): AppEnvelope =
        sendEnvelope(groupId, conversationId, env, nowMs)

    fun nextLamport(conversationId: ByteArray): Long {
        val maxStored = database.messagingDao().maxLamport(conversationId) ?: 0L
        return LamportClock.next(maxStored, maxStored)
    }

    private fun AppEnvelope.toMessageEntity(nowMs: Long, isOutgoing: Boolean, deliveryState: Int) = MessageEntity(
        msgId = msgId,
        conversationId = conversationId,
        senderDeviceId = senderDeviceId,
        senderMemberId = senderMemberId,
        lamport = lamportClock,
        localReceivedAtMs = nowMs,
        replyToMsgId = replyToMsgId,
        expiresAtMs = expiresAtUnixMs,
        kind = kind.wire,
        textBody = if (kind == AppEnvelopeKind.TEXT) textBody() else null,
        payloadCbor = bodyBytes,
        deliveryState = deliveryState,
        isOutgoing = if (isOutgoing) 1 else 0,
        deletedMarker = 0,
    )

    private fun parseInnerSafely(bytes: ByteArray): AppEnvelope? = try {
        AppEnvelope.decode(bytes)
    } catch (_: Exception) {
        null
    }

    private fun extractErrorCode(message: String?): ErrorCode {
        val code = message?.substringBefore(' ') ?: ""
        return ErrorCode.entries.firstOrNull { it.symbol == code } ?: ErrorCode.MLS_POLICY_REJECTED
    }

    companion object {
        const val TOMBSTONE_DELETED_MARKER = 1
        const val EXPIRED_DELETED_MARKER = 2
        val VISIBLE_KINDS = setOf(
            AppEnvelopeKind.TEXT,
            AppEnvelopeKind.FILE_META,
            AppEnvelopeKind.VOICE_NOTE_META,
        )

        /**
         * Removes a message row completely (clean delete): row, FTS entry, companion legacy
         * `FILE_KEY` rows for the same attachment blob, and message-attachment blob references
         * so reference-counted GC can reclaim the blob. Vault manifest references are untouched.
         */
        fun deleteMessageCompletely(db: SvakaDatabase, targetMsgId: ByteArray) {
            val msgDao = db.messagingDao()
            val vdao = db.vaultDao()
            val target = msgDao.message(targetMsgId) ?: return
            val blobId = payloadBlobIdOf(target)
            if (blobId != null) {
                for (row in msgDao.hiddenKeyRows(target.conversationId)) {
                    if (payloadBlobIdOf(row) == blobId) {
                        vdao.deleteAllBlobReferencesForOwner(SealedDekIntake.OWNER_MESSAGE_ATTACHMENT, row.msgId)
                        msgDao.cancelOutbox(row.msgId)
                        msgDao.hardDeleteMessage(row.msgId)
                        msgDao.deleteFts(hexOf(row.msgId))
                    }
                }
            }
            vdao.deleteAllBlobReferencesForOwner(SealedDekIntake.OWNER_MESSAGE_ATTACHMENT, targetMsgId)
            msgDao.cancelOutbox(targetMsgId)
            msgDao.hardDeleteMessage(targetMsgId)
            msgDao.deleteFts(hexOf(targetMsgId))
        }

        private fun payloadBlobIdOf(row: MessageEntity): String? = runCatching {
            val payload = row.payloadCbor ?: return@runCatching null
            when (row.kind) {
                2 -> FileMetaPayload.decode(payload).blobId
                3 -> BlobKeyEnvelope.decode(payload).blobId
                4 -> VoiceNoteMetaPayload.decode(payload).blobId
                else -> null
            }
        }.getOrNull()

        fun ftsMatchQuery(userQuery: String): String? {
            val tokens = userQuery.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }.take(16)
            if (tokens.isEmpty()) return null
            return tokens.joinToString(" ") { token ->
                "\"" + token.replace("\"", "\"\"") + "\""
            }
        }

        fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

        fun hexOf(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

        fun hexToBytes(s: String): ByteArray? {
            if (s.length % 2 != 0) return null
            return try {
                ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
            } catch (_: Exception) {
                null
            }
        }

        private fun hexKey(b: ByteArray) = hexOf(b)
    }
}
