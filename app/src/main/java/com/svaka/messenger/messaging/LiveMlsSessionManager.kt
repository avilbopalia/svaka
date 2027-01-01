package com.svaka.messenger.messaging

import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.mls.api.MlsEngine
import com.svaka.messenger.nativebridge.MlsClientHandle
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.roster.SafetyNumbers
import com.svaka.messenger.vault.crypto.SealedDekIntake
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
    private val clock: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
) {
    private var handle: MlsClientHandle? = null
    private var coordinatorRef: MlsMessageCoordinator? = null

    /** Set by the calls layer after construction; invoked for incoming CALL_SESSION/CALL_SIGNAL. */
    @Volatile
    var onCallControl: ((senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray) -> Unit)? = null

    @Synchronized
    fun ensureHandle(): MlsClientHandle {
        handle?.let { return it }
        val created = handleFactory()
        handle = created
        return created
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
            engineProvider().reloadGroupFromStorage(h, existing.groupId, existing.storageVersion, existing.statePayload)
                .getOrElse { throw ProtocolException(ErrorCode.STORAGE_TX_ABORTED, "MLS group reload failed", it) }
            return existing.groupId.copyOf()
        }
        val groupId = ByteArray(32).also { random.nextBytes(it) }
        coordinator().createSoloGroup(groupId, conversationId, clock())
        return groupId
    }

    @Synchronized
    fun sendText(conversationId: ByteArray, text: String, nowMs: Long = clock()): AppEnvelope {
        val groupId = ensureGroupForConversation(conversationId)
        return coordinator().sendText(groupId, conversationId, text, nowMs)
    }

    /** Best-effort Delete-for-everyone: sends tombstone envelope, then purges local content+FTS. */
    @Synchronized
    fun deleteForEveryone(conversationId: ByteArray, targetMsgId: ByteArray, nowMs: Long = clock()) {
        val db = databaseProvider()
        val groupId = ensureGroupForConversation(conversationId)
        coordinator().sendTombstone(groupId, conversationId, targetMsgId, nowMs)
        db.runInTransaction {
            db.messagingDao().purgeMessageContent(targetMsgId, DeliveryState.PURGED.wire, MlsMessageCoordinator.TOMBSTONE_DELETED_MARKER)
            db.messagingDao().deleteFts(hexOf(targetMsgId))
        }
    }

    /** Delete-for-me in one transaction: blob soft-links + message row + FTS row (§8.5 TX_UnlinkMessage). */
    @Synchronized
    fun deleteForMe(targetMsgId: ByteArray) {
        val db = databaseProvider()
        db.runInTransaction {
            db.vaultDao().deleteAllBlobReferencesForOwner(SealedDekIntake.OWNER_MESSAGE_ATTACHMENT, targetMsgId)
            db.messagingDao().hardDeleteMessage(targetMsgId)
            db.messagingDao().deleteFts(hexOf(targetMsgId))
        }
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
