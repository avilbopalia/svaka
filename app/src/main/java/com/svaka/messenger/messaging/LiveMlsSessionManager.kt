package com.svaka.messenger.messaging

import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.roster.SafetyNumbers
import com.svaka.messenger.sync.SequenceVector
import com.svaka.messenger.transport.RelayAdmission
import com.svaka.messenger.transport.RelayCacheStore
import com.svaka.messenger.transport.RelayEnvelope
import com.svaka.messenger.transport.SyncFrames
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Live-process MLS session used by `AppServices` (main process): one OpenMLS client handle,
 * one coordinator, all calls serialized on this manager's lock (single-threaded MLS discipline).
 * Group state is authoritative in SQLCipher (`group_states.state_payload`); on every use an
 * existing group is rehydrated into the native client with `reloadGroupFromStorage`.
 */
class LiveMlsSessionManager(
    private val databaseProvider: () -> SvakaDatabase,
    private val engineProvider: () -> MlsEngine,
    private val handleFactory: () -> MlsClientHandle,
    private val localDeviceIdProvider: () -> ByteArray,
    private val localMemberIdProvider: () -> ByteArray,
    private val signLocalDevice: (ByteArray) -> ByteArray,
    private val signTransport: (ByteArray) -> ByteArray,
    private val rosterViewProvider: () -> RosterStateView,
    private val deletedMessageRecorder: (ByteArray) -> Unit = {},
    private val isMessageDeleted: (ByteArray) -> Boolean = { false },
    private val clock: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
    private val onClientStateMutated: ((MlsClientHandle) -> Unit)? = null,
) {
    private var handle: MlsClientHandle? = null
    private var coordinatorRef: MlsMessageCoordinator? = null

    /** Set by the calls layer after construction; invoked for incoming CALL_SESSION/CALL_SIGNAL. */
    @Volatile
    var onCallControl: ((senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray) -> Unit)? = null

    /** Bounded peer relay cache enforcing §6.2 quotas on inbound sync envelopes. */
    val relayCache = RelayCacheStore(clockSec = { clock() / 1000L })

    /** Set by the settings layer after construction; invoked for incoming CHAT_SETTING bodies. */
    @Volatile
    var onChatSetting: ((senderDeviceId: ByteArray, body: ChatSettingBody, conversationId: ByteArray) -> Unit)? = null

    /** Set by the vault layer; invoked for incoming VAULT_MANIFEST / VAULT_FILE_KEY envelopes. */
    @Volatile
    var onVaultSync: ((senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray) -> Unit)? = null

    /** Set by the vault layer; seals incoming `FILE_KEY` DEKs to the local Vault Envelope key. */
    @Volatile
    var localPublicEncryptProvider: (() -> com.google.crypto.tink.HybridEncrypt)? = null

    /**
     * Before-encrypt commit catch-up: invoked (bounded, non-throwing) before sending new
     * application ciphertext so a peer that is behind on commits pulls them first. Wired by
     * the sync layer (throttled LAN SyncHello exchange); must never block the MLS thread long.
     */
    @Volatile
    var beforeEncryptCatchUp: (() -> Unit)? = null

    @Synchronized
    fun ensureHandle(): MlsClientHandle {
        handle?.let { return it }
        val created = handleFactory()
        handle = created
        return created
    }

    /** Closes and drops the in-RAM native MLS handle and coordinator (called on lock). */
    @Synchronized
    fun closeSession() {
        val h = handle
        handle = null
        coordinatorRef = null
        if (h != null) {
            runCatching { onClientStateMutated?.invoke(h) }
            runCatching { engineProvider().closeClient(h) }
        }
    }

    private fun notifyStateMutated() {
        handle?.let { h -> runCatching { onClientStateMutated?.invoke(h) } }
    }

    @Synchronized
    fun coordinator(): MlsMessageCoordinator {
        coordinatorRef?.let { return it }
        val db = databaseProvider()
        val h = ensureHandle()
        val c = MlsMessageCoordinator(
            database = db,
            engine = engineProvider(),
            handle = h,
            localDeviceId = localDeviceIdProvider(),
            localMemberId = localMemberIdProvider(),
            signTransport = signTransport,
            rosterView = rosterViewProvider,
            clock = clock,
            random = random,
            onCallControl = { sender, kind, body, conv ->
                onCallControl?.invoke(sender, kind, body, conv)
            },
            onChatSetting = { sender, body, conv ->
                onChatSetting?.invoke(sender, body, conv)
            },
            onVaultSync = { sender, kind, body, conv ->
                onVaultSync?.invoke(sender, kind, body, conv)
            },
            onHistoryBackfill = { sender, conv, body ->
                runCatching { receiveHistoryBackfill(sender, conv, body) }
            },
            localPublicEncryptProvider = { localPublicEncryptProvider?.invoke() },
        )
        coordinatorRef = c
        return c
    }

    /** Returns the existing Family conversation id, creating conversation + solo group if absent. */
    @Synchronized
    fun ensureFamilyConversation(): ByteArray {
        val db = databaseProvider()
        db.messagingDao().familyConversation()?.let { existing ->
            ensureGroupForConversation(existing.conversationId)
            return existing.conversationId.copyOf()
        }
        val conversationId = ByteArray(16).also { random.nextBytes(it) }
        val groupId = ByteArray(32).also { random.nextBytes(it) }
        val localDeviceId = localDeviceIdProvider()
        val rosterVersion = runCatching { db.rosterDao().familyMeta()?.rosterVersion }.getOrNull() ?: 1L
        val descriptor = com.svaka.messenger.messaging.ConversationDescriptor.createSigned(
            conversationId = conversationId,
            groupId = groupId,
            type = ConversationType.FAMILY,
            scopeMemberIds = emptyList(),
            rosterVersion = rosterVersion,
            sequencerPriorityDeviceIds = priorityDeviceIds(),
            creatorDeviceId = localDeviceId,
            sign = signLocalDevice,
        )
        db.mlsDao().insertConversation(
            ConversationEntity(
                conversationId = conversationId,
                kind = ConversationType.FAMILY.wire,
                familyGroup = 1,
                groupDescriptor = descriptor.encode(),
            ),
        )
        coordinator().createSoloGroup(groupId, conversationId, clock())
        notifyStateMutated()
        return conversationId
    }

    /** Ensures a native group exists (and is rehydrated) for [conversationId]; returns groupId. */
    @Synchronized
    fun ensureGroupForConversation(conversationId: ByteArray): ByteArray {
        require(conversationId.size == 16) { "conversationId must be 16 bytes" }
        val db = databaseProvider()
        val existing = db.messagingDao().groupStateByConversation(conversationId)
        val h = ensureHandle()
        if (existing != null) {
            val meta = engineProvider().reloadGroupFromStorage(h, existing.groupId, existing.storageVersion, existing.statePayload)
                .getOrElse { throw ProtocolException(ErrorCode.STORAGE_TX_ABORTED, "MLS group reload failed", it) }
            addMissingDevicesFromPool(existing.groupId, conversationId, meta.leafDeviceIds)
            notifyStateMutated()
            return existing.groupId.copyOf()
        }
        val groupId = ByteArray(32).also { random.nextBytes(it) }
        val created = coordinator().createSoloGroup(groupId, conversationId, clock())
        addMissingDevicesFromPool(groupId, conversationId, created.meta.leafDeviceIds)
        notifyStateMutated()
        return groupId
    }

    /**
     * Sequencer auto-Add: when this device is the conversation's sequencer (priority list or
     * creator), Add every active roster device that is missing from the group and has an
     * unused KeyPackage in the pool. Each Add is one staged commit; the COMMIT/WELCOME
     * artifacts land in the outbox via `MlsCommitTransaction` for LAN-sync delivery.
     * Single-use packages are deleted from the pool only after a successful Add commit.
     */
    @Synchronized
    fun addMissingDevicesFromPool(groupId: ByteArray, conversationId: ByteArray, currentLeafDeviceIds: List<ByteArray>) {
        val db = databaseProvider()
        val local = localDeviceIdProvider()
        val conv = db.mlsDao().conversation(conversationId) ?: return
        val descriptor = runCatching { ConversationDescriptor.decode(conv.groupDescriptor) }.getOrNull() ?: return
        val descriptorVerdict = descriptor.verifyAgainstRoster(rosterViewProvider())
        if (descriptorVerdict is AuthorityVerdict.Denied) return
        val isSequencer = descriptor.sequencerPriorityDeviceIds.any { it.contentEquals(local) } ||
            descriptor.creatorDeviceId.contentEquals(local)
        if (!isSequencer) return
        val leaves = currentLeafDeviceIds.map { it.toList() }.toMutableSet()
        val nowSec = clock() / 1000L
        val activeDevices = if (conv.kind == ConversationType.SELF_SYNC.wire) {
            val owner = conv.selfSyncOwner
            rosterViewProvider().activeDevices().filter { dev ->
                owner != null && dev.memberId.contentEquals(owner)
            }
        } else {
            rosterViewProvider().activeDevices()
        }
        for (device in activeDevices) {
            if (device.deviceId.contentEquals(local)) continue
            if (leaves.contains(device.deviceId.toList())) continue
            val row = db.keyPackageDao().findOldestAvailableSync(device.deviceId, nowSec) ?: continue
            val wrapper = runCatching {
                com.svaka.messenger.roster.SignedKeyPackage.decodeAndVerify(row.wrapperBytes)
            }.getOrNull() ?: continue
            if (!wrapper.deviceId.contentEquals(device.deviceId)) continue
            val memberOk = wrapper.memberId.contentEquals(device.memberId) ||
                wrapper.memberId.all { it == 0.toByte() }
            if (!memberOk) continue
            // Conversation scope: only devices of the conversation's members may be added.
            val inScope = when (conv.kind) {
                ConversationType.DIRECT.wire -> device.memberId.contentEquals(conv.memberA) || device.memberId.contentEquals(conv.memberB)
                ConversationType.SELF_SYNC.wire -> conv.selfSyncOwner != null && device.memberId.contentEquals(conv.selfSyncOwner)
                else -> true
            }
            if (!inScope) continue
            val added = runCatching {
                coordinator().addDevices(groupId, conversationId, listOf(wrapper))
            }.getOrNull() ?: continue
            db.keyPackageDao().deleteAvailable(row.keyPackageHash)
            leaves.addAll(added.first.meta.leafDeviceIds.map { it.toList() })
        }
    }

    /**
     * Joiner-side Welcome intake: creates the conversation row from the signed descriptor
     * (if absent) and commits the Welcome atomically. Returns the conversation id.
     */
    @Synchronized
    fun joinGroupFromWelcome(descriptorBytes: ByteArray, welcomeBytes: ByteArray): ByteArray {
        val db = databaseProvider()
        val descriptor = ConversationDescriptor.decode(descriptorBytes)
        val verdict = descriptor.verifyAgainstRoster(rosterViewProvider())
        if (verdict is AuthorityVerdict.Denied) {
            throw ProtocolException(ErrorCode.MLS_POLICY_REJECTED, verdict.detail)
        }
        if (db.mlsDao().conversation(descriptor.conversationId) == null) {
            db.mlsDao().insertConversation(
                ConversationEntity(
                    conversationId = descriptor.conversationId,
                    kind = descriptor.type.wire,
                    familyGroup = if (descriptor.type == ConversationType.FAMILY) 1 else 0,
                    selfSyncOwner = if (descriptor.type == ConversationType.SELF_SYNC) {
                        descriptor.scopeMemberIds.firstOrNull()
                    } else {
                        null
                    },
                    groupDescriptor = descriptorBytes.copyOf(),
                ),
            )
        } else {
            // Re-verify a stored descriptor on every join attempt.
            val stored = db.mlsDao().conversation(descriptor.conversationId)?.groupDescriptor
            if (stored != null) {
                val storedDescriptor = runCatching { ConversationDescriptor.decode(stored) }.getOrNull()
                if (storedDescriptor != null) {
                    val v = storedDescriptor.verifyAgainstRoster(rosterViewProvider())
                    if (v is AuthorityVerdict.Denied) throw ProtocolException(ErrorCode.MLS_POLICY_REJECTED, v.detail)
                }
            }
        }
        coordinator().joinFromWelcome(welcomeBytes, descriptor.conversationId)
        notifyStateMutated()
        return descriptor.conversationId.copyOf()
    }

    /**
     * Opt-in history backfill sender: pages local visible messages of [conversationId]
     * (optionally only older than [beforeMs]) and sends them as chunked HISTORY_BACKFILL envelopes.
     */
    @Synchronized
    fun sendHistoryBackfill(conversationId: ByteArray, beforeMs: Long = Long.MAX_VALUE, chunkSize: Int = 20): Int {
        val db = databaseProvider()
        val groupId = ensureGroupForConversation(conversationId)
        val records = ArrayList<com.svaka.messenger.data.db.MessageEntity>()
        var offset = 0
        val page = 200
        while (records.size < MAX_BACKFILL_RECORDS) {
            val rows = db.messagingDao().messagesPage(conversationId, page, offset)
            if (rows.isEmpty()) break
            records += rows.filter {
                it.localReceivedAtMs <= beforeMs && it.deletedMarker == 0 && it.kind != AppEnvelopeKind.FILE_KEY.wire
            }
            if (rows.size < page) break
            offset += page
        }
        return coordinator().sendHistoryBackfill(groupId, conversationId, records, chunkSize)
    }

    /**
     * History backfill receiver: inserts missing messages by original `msgId` (existing rows are
     * never overwritten; conflicting content for the same id is ignored as forged duplicate).
     */
    @Synchronized
    internal fun receiveHistoryBackfill(senderDeviceId: ByteArray, conversationId: ByteArray, bodyBytes: ByteArray): Int {
        val body = HistoryBackfillBody.decode(bodyBytes)
        val db = databaseProvider()
        val msgDao = db.messagingDao()
        var applied = 0
        for (rec in body.records) {
            if (msgDao.message(rec.msgId) != null) continue
            // Never resurrect a message that was deleted/tombstoned.
            if (isMessageDeleted(rec.msgId)) continue
            // Control-only attachment key envelopes are never user-visible history.
            if (rec.kind == AppEnvelopeKind.FILE_KEY.wire) continue
            // Validate kind and numeric fields carried by untrusted backfill records.
            if (rec.kind !in setOf(AppEnvelopeKind.TEXT.wire, AppEnvelopeKind.FILE_META.wire, AppEnvelopeKind.VOICE_NOTE_META.wire)) continue
            if (rec.lamport < 0 || rec.localReceivedAtMs < 0) continue
            if (rec.kind == AppEnvelopeKind.FILE_META.wire && rec.payloadCbor != null) {
                runCatching { com.svaka.messenger.messaging.FileMetaPayload.decode(rec.payloadCbor) } ?: continue
            }
            if (rec.kind == AppEnvelopeKind.VOICE_NOTE_META.wire && rec.payloadCbor != null) {
                runCatching { com.svaka.messenger.messaging.VoiceNoteMetaPayload.decode(rec.payloadCbor) } ?: continue
            }
            val senderMember = rosterViewProvider().device(senderDeviceId)?.memberId ?: ByteArray(16)
            if (rosterViewProvider().device(senderDeviceId)?.status != com.svaka.messenger.roster.DeviceStatus.ACTIVE) continue
            db.runInTransaction {
                msgDao.insertMessageIfAbsent(
                    com.svaka.messenger.data.db.MessageEntity(
                        msgId = rec.msgId.copyOf(),
                        conversationId = conversationId.copyOf(),
                        senderDeviceId = senderDeviceId.copyOf(),
                        senderMemberId = senderMember.copyOf(),
                        lamport = rec.lamport,
                        localReceivedAtMs = rec.localReceivedAtMs,
                        kind = rec.kind,
                        textBody = rec.textBody,
                        payloadCbor = rec.payloadCbor?.copyOf(),
                        deliveryState = DeliveryState.DELIVERED.wire,
                        isOutgoing = 0,
                        deletedMarker = 0,
                    ),
                )
                if (rec.kind == AppEnvelopeKind.TEXT.wire && rec.textBody != null) {
                    val hex = rec.msgId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    msgDao.insertFts(hex, rec.textBody)
                }
            }
            applied++
        }
        return applied
    }

    private companion object {
        const val MAX_BACKFILL_RECORDS = 5_000
    }

    /** Builds this device's sync hello: origin sequence vectors + group commit heads. */
    @Synchronized
    fun buildSyncHello(): com.svaka.messenger.sync.SyncHello {
        val db = databaseProvider()
        val local = localDeviceIdProvider()
        val origins = ArrayList<com.svaka.messenger.sync.SyncOriginState>()
        val commits = ArrayList<com.svaka.messenger.sync.SyncGroupCommit>()
        for (conv in db.mlsDao().allConversations()) {
            val gs = db.messagingDao().groupStateByConversation(conv.conversationId) ?: continue
            commits += com.svaka.messenger.sync.SyncGroupCommit(gs.groupId, gs.lastCommitSeq, gs.lastCommitHash.copyOf())
            val counter = db.messagingDao().activeSendCounter(gs.groupId) ?: continue
            val seqs = db.messagingDao().originSeqsFor(counter.groupTag, local).toSet()
            if (seqs.isNotEmpty()) {
                val floor = maxOf(1L, relayCache.floorFor(local))
                origins += com.svaka.messenger.sync.SyncOriginState(
                    counter.groupTag, local, com.svaka.messenger.sync.SequenceVector.build(floor, seqs),
                )
            }
        }
        return com.svaka.messenger.sync.SyncHello(origins, commits)
    }

    /**
     * Handles a peer's sync hello (Algorithm E + before-encrypt commit catch-up): returns
     * `(frameKind, bodyBytes)` frames — our own hello, missing commit_log envelopes for groups
     * where the peer is behind, and relay envelopes the peer lacks per its sequence vectors.
     */
    @Synchronized
    fun handleSyncHello(senderDeviceId: ByteArray, hello: com.svaka.messenger.sync.SyncHello): List<Pair<Byte, ByteArray>> {
        val db = databaseProvider()
        val frames = ArrayList<Pair<Byte, ByteArray>>()
        // Only an ACTIVE roster device gets catch-up data.
        val senderDevice = db.rosterDao().device(senderDeviceId) ?: return emptyList()
        if (senderDevice.status != 1) return emptyList()
        frames += SyncFrames.KIND_HELLO to buildSyncHello().encode()
        val maxSyncFrames = 512
        val sentRelay = HashSet<String>()
        for (conv in db.mlsDao().allConversations()) {
            if (frames.size >= maxSyncFrames) break
            val inScope = when (runCatching { ConversationType.fromWire(conv.kind) }.getOrNull()) {
                ConversationType.FAMILY -> true
                ConversationType.DIRECT -> conv.memberA != null && senderDevice.memberId.contentEquals(conv.memberA) ||
                    conv.memberB != null && senderDevice.memberId.contentEquals(conv.memberB)
                ConversationType.SELF_SYNC -> conv.selfSyncOwner != null && senderDevice.memberId.contentEquals(conv.selfSyncOwner)
                else -> false
            }
            if (!inScope) continue
            val gs = db.messagingDao().groupStateByConversation(conv.conversationId) ?: continue
            val peer = hello.commitFor(gs.groupId)
            val peerSeq = peer?.lastCommitSeq ?: 0L
            for (entry in db.mlsDao().commitLog(gs.groupId)) {
                if (frames.size >= maxSyncFrames) break
                if (entry.commitSeq > peerSeq) {
                    frames += SyncFrames.KIND_COMMIT_CATCHUP to entry.envelopeBytes.copyOf()
                }
            }
        }
        for (o in hello.origins) {
            if (frames.size >= maxSyncFrames) break
            val ourSeqs = db.messagingDao().originSeqsFor(o.groupTag, o.originDeviceId).toSet()
            for (seq in ourSeqs) {
                if (frames.size >= maxSyncFrames) break
                if (o.vector.peerHas(seq)) continue
                val key = o.groupTag.joinToString("") { "%02x".format(it.toInt() and 0xff) } + ":" +
                    o.originDeviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) } + ":$seq"
                if (!sentRelay.add(key)) continue
                val rows = db.messagingDao().relayEnvelopesBySeq(o.groupTag, o.originDeviceId, seq, seq)
                for (row in rows) {
                    if (frames.size >= maxSyncFrames) break
                    frames += SyncFrames.KIND_RELAY to row.outerWireBytes.copyOf()
                }
            }
        }
        return frames
    }

    /** Applies a catch-up MLS commit from [senderDeviceId] to whichever local group it belongs. */
    @Synchronized
    fun applyCommitCatchUp(senderDeviceId: ByteArray, commitBytes: ByteArray): Boolean {
        val db = databaseProvider()
        for (conv in db.mlsDao().allConversations()) {
            val gs = db.messagingDao().groupStateByConversation(conv.conversationId) ?: continue
            val result = runCatching {
                coordinator().receiveMlsBytes(gs.groupId, conv.conversationId, commitBytes, senderDeviceId)
            }.getOrNull() ?: continue
            if (result is MlsReceiveResult.Applied) {
                notifyStateMutated()
                return true
            }
        }
        return false
    }

    /** Signed descriptor bytes for the conversation whose group is [groupId] (sync welcome frames). */
    @Synchronized
    fun descriptorBytesForGroup(groupId: ByteArray): ByteArray? {
        val db = databaseProvider()
        for (conv in db.mlsDao().allConversations()) {
            val descriptor = runCatching { ConversationDescriptor.decode(conv.groupDescriptor) }.getOrNull() ?: continue
            if (descriptor.groupId.contentEquals(groupId)) return conv.groupDescriptor.copyOf()
        }
        return null
    }

    /**
     * Inbound LAN-sync intake for one signed relay envelope: verifies the origin transport
     * signature against the roster, applies relay-cache quotas, then hands the MLS wire to
     * the matching local group. Welcome wire bytes are refused here (they must arrive as
     * kind-2 sync frames carrying the descriptor). Returns true when applied to a group.
     */
    @Synchronized
    fun ingestRelayEnvelope(relayWireBytes: ByteArray): Boolean {
        val db = databaseProvider()
        val relay = runCatching {
            RelayEnvelope.decodeAndVerify(
                bytes = relayWireBytes,
                nowUnixSec = clock() / 1000L,
                transportPublicKeyFor = { devId ->
                    db.rosterDao().device(devId)?.takeIf { it.status == 1 }?.transportPubkey
                },
            )
        }.getOrNull() ?: return false
        if (relayCache.offer(relay) != RelayAdmission.Accepted) return false
        if (SyncFrames.isWelcomeWire(relay.mlsCiphertextBytes)) return false
        for (conv in db.mlsDao().allConversations()) {
            val group = db.messagingDao().groupStateByConversation(conv.conversationId) ?: continue
            val result = runCatching {
                coordinator().receiveMlsBytes(
                    group.groupId, conv.conversationId, relay.mlsCiphertextBytes, relay.originDeviceId,
                )
            }.getOrNull() ?: continue
            if (result is MlsReceiveResult.Applied) {
                notifyStateMutated()
                return true
            }
        }
        return false
    }

    @Synchronized
    fun removeDeviceFromGroups(deviceId: ByteArray) {
        val db = databaseProvider()
        for (conv in db.mlsDao().allConversations()) {
            val gs = db.messagingDao().groupStateByConversation(conv.conversationId) ?: continue
            val h = ensureHandle()
            val meta = runCatching {
                engineProvider().reloadGroupFromStorage(h, gs.groupId, gs.storageVersion, gs.statePayload)
            }.getOrNull()?.getOrNull() ?: continue
            if (!meta.leafDeviceIds.any { it.contentEquals(deviceId) }) continue
            val descriptor = runCatching { ConversationDescriptor.decode(conv.groupDescriptor) }.getOrNull() ?: continue
            val local = localDeviceIdProvider()
            val isSequencer = descriptor.sequencerPriorityDeviceIds.any { it.contentEquals(local) } ||
                descriptor.creatorDeviceId.contentEquals(local)
            if (!isSequencer) continue
            runCatching { coordinator().removeDevices(gs.groupId, conv.conversationId, listOf(deviceId)) }
            notifyStateMutated()
        }
    }

    @Synchronized
    fun ensureSelfSyncGroup(): Pair<ByteArray, ByteArray> {
        val db = databaseProvider()
        val owner = localMemberIdProvider()
        db.messagingDao().selfSyncConversation(owner)?.let { existing ->
            val groupId = ensureGroupForConversation(existing.conversationId)
            return existing.conversationId.copyOf() to groupId
        }
        val conversationId = ByteArray(16).also { random.nextBytes(it) }
        val groupId = ByteArray(32).also { random.nextBytes(it) }
        val descriptor = ConversationDescriptor.createSigned(
            conversationId = conversationId,
            groupId = groupId,
            type = ConversationType.SELF_SYNC,
            scopeMemberIds = listOf(owner),
            rosterVersion = runCatching { db.rosterDao().familyMeta()?.rosterVersion }.getOrNull() ?: 1L,
            sequencerPriorityDeviceIds = priorityDeviceIds(),
            creatorDeviceId = localDeviceIdProvider(),
            sign = signLocalDevice,
        )
        db.mlsDao().insertConversation(
            ConversationEntity(
                conversationId = conversationId,
                kind = ConversationType.SELF_SYNC.wire,
                selfSyncOwner = owner.copyOf(),
                groupDescriptor = descriptor.encode(),
            ),
        )
        coordinator().createSoloGroup(groupId, conversationId, clock())
        notifyStateMutated()
        return conversationId to groupId
    }

    @Synchronized
    fun sendText(conversationId: ByteArray, text: String, nowMs: Long = clock()): AppEnvelope {
        val groupId = ensureGroupForConversation(conversationId)
        runCatching { beforeEncryptCatchUp?.invoke() }
        val env = coordinator().sendText(groupId, conversationId, text, nowMs)
        notifyStateMutated()
        return env
    }

    /** Best-effort Delete-for-everyone: sends tombstone envelope, then removes the local row cleanly. */
    @Synchronized
    fun deleteForEveryone(conversationId: ByteArray, targetMsgId: ByteArray, nowMs: Long = clock()) {
        val db = databaseProvider()
        val groupId = ensureGroupForConversation(conversationId)
        coordinator().sendTombstone(groupId, conversationId, targetMsgId, nowMs)
        db.runInTransaction {
            MlsMessageCoordinator.deleteMessageCompletely(db, targetMsgId)
        }
        deletedMessageRecorder(targetMsgId)
    }

    /**
     * Delete-for-me in one transaction: blob soft-links + message row + FTS row (§8.5 TX_UnlinkMessage).
     * For attachment bubbles, legacy hidden key rows for the same blob are removed as well so the
     * blob reference count can reach zero.
     */
    @Synchronized
    fun deleteForMe(targetMsgId: ByteArray) {
        val db = databaseProvider()
        db.runInTransaction {
            MlsMessageCoordinator.deleteMessageCompletely(db, targetMsgId)
        }
        deletedMessageRecorder(targetMsgId)
    }

    @Synchronized
    fun setReadReceipts(conversationId: ByteArray, enabled: Boolean) {
        val db = databaseProvider()
        if (db.messagingDao().updateReadReceipts(conversationId, if (enabled) 1 else 0) != 1) {
            throw IllegalArgumentException("conversation not found")
        }
    }

    /** Persists the current safety-number set-hash for the conversation peer (or self for Family). */
    @Synchronized
    fun acknowledgeSafety(conversationId: ByteArray, nowMs: Long = clock()) {
        val db = databaseProvider()
        val conv = db.mlsDao().conversation(conversationId) ?: throw IllegalArgumentException("conversation not found")
        val localMember = localMemberIdProvider()
        val targetMember = when (ConversationType.fromWire(conv.kind)) {
            ConversationType.FAMILY -> localMember
            ConversationType.DIRECT -> {
                val a = conv.memberA
                val b = conv.memberB
                when {
                    a != null && MessageDigest.isEqual(a, localMember) -> b
                    b != null && MessageDigest.isEqual(b, localMember) -> a
                    else -> a ?: b
                }
            }
            ConversationType.SELF_SYNC -> conv.selfSyncOwner ?: localMember
        } ?: localMember
        val roster = rosterViewProvider()
        val pubs = roster.activeDevicesOf(targetMember).map { it.keystorePubSec1 }
        val entity = SafetyNumbersPubkeysSaver(
            memberId = targetMember.copyOf(),
            pubkeysSetHash = SafetyNumbers.pubkeysSetHash(pubs),
            verifiedAtMs = nowMs,
        )
        db.rosterDao().upsertSafetyVerification(entity)
    }

    /** Drains due outbox rows through [send] (live transport supplied by AppServices). */
    @Synchronized
    fun syncNow(
        nowMs: Long = clock(),
        send: (com.svaka.messenger.data.db.OutboxEntity) -> OutboxSendOutcome,
    ): OutboxDispatchReport = coordinator().buildOutboxDispatcher(send).runDue(nowMs)

    private fun priorityDeviceIds(): List<ByteArray> {
        val local = localDeviceIdProvider()
        return runCatching {
            val st = rosterViewProvider()
            val devs = st.activeAdminMemberIds().flatMap { st.activeDevicesOf(it) }.map { it.deviceId }
            when {
                devs.any { MessageDigest.isEqual(it, local) } -> devs
                devs.isNotEmpty() -> devs + local
                else -> listOf(local)
            }
        }.getOrDefault(listOf(local))
    }

    private fun SafetyNumbersPubkeysSaver(memberId: ByteArray, pubkeysSetHash: ByteArray, verifiedAtMs: Long) =
        com.svaka.messenger.data.db.SafetyVerificationEntity(memberId, pubkeysSetHash, verifiedAtMs)

    private fun hexOf(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
