package com.svaka.messenger.push

import com.svaka.messenger.data.db.InviteDao
import com.svaka.messenger.data.db.SeenPushTicketEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.security.lock.StagingAppendResult
import com.svaka.messenger.security.lock.StrictStagingStore
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.decodeCanonicalMap
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.text

sealed interface PushWakeResult {
    data class SyncWake(val kind: PushTicket.Kind, val originDeviceId: ByteArray) : PushWakeResult

    data class CallRingWake(val callSessionId: ByteArray, val originDeviceId: ByteArray, val ticketId: ByteArray) : PushWakeResult

    data class Dropped(val reason: DropReason, val code: ErrorCode? = null) : PushWakeResult

    data class Staged(val appendResult: StagingAppendResult) : PushWakeResult
}

enum class DropReason {
    NO_SUBSCRIPTION_KEYS,
    DECRYPT_FAILED,
    MALFORMED_TICKET,
    REJECTED_TICKET,
    RATE_LIMITED,
    CLEARTEXT_TOO_LARGE,
    STAGING_REJECTED,
}

/** Fixed-window anti-abuse wake rate limiter (IR-03: leaked UnifiedPush subscription wake spam). */
class PushWakeRateLimiter(
    private val maxWakesPerWindow: Int = 40,
    private val windowMs: Long = 60_000L,
    private val monotonicMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private var windowStartMs: Long = Long.MIN_VALUE
    private var count: Int = 0

    @Synchronized
    fun tryAcquire(): Boolean {
        val now = monotonicMs()
        if (now - windowStartMs >= windowMs || windowStartMs == Long.MIN_VALUE) {
            windowStartMs = now
            count = 0
        }
        if (count >= maxWakesPerWindow) return false
        count++
        return true
    }
}

/**
 * Receiver-side push intake: RFC 8291 decrypt (if connector has not already decrypted) →
 * `PushTicket` Ed25519 signature + active roster + freshness window + atomic `seen_push_tickets`
 * replay check in Room. Decrypted bytes are zeroized in `finally`.
 *
 * Accepted tickets never contain chat text: they only schedule an authenticated MLS sync
 * (or ring an admitted `CALL_INVITE`). All notifications are built later from locally decrypted data.
 */
class PushIntakeCoordinator(
    private val store: PushKeyStore,
    private val database: SvakaDatabase?,
    private val isActiveRosterDevice: (ByteArray) -> Boolean,
    private val originTransportPubKey: (ByteArray) -> ByteArray?,
    private val wallNowSec: () -> Long = { System.currentTimeMillis() / 1000L },
    private val rateLimiter: PushWakeRateLimiter = PushWakeRateLimiter(),
    private val stagingStore: StrictStagingStore? = null,
    private val isStrictLocked: () -> Boolean = { database == null },
) {
    fun handlePush(instance: String, messageContent: ByteArray, connectorDecrypted: Boolean): PushWakeResult {
        if (messageContent.size > MAX_TICKET_INPUT_BYTES) {
            return PushWakeResult.Dropped(DropReason.CLEARTEXT_TOO_LARGE)
        }
        if (!rateLimiter.tryAcquire()) {
            return PushWakeResult.Dropped(DropReason.RATE_LIMITED)
        }
        val db = database
        if (isStrictLocked() || db == null) {
            val staging = stagingStore ?: return PushWakeResult.Dropped(DropReason.STAGING_REJECTED)
            val stagedFrame = encodeStagedPush(instance, connectorDecrypted, messageContent)
            val appendResult = runCatching { staging.append(stagedFrame) }
                .getOrElse { return PushWakeResult.Dropped(DropReason.STAGING_REJECTED) }
            return if (appendResult == StagingAppendResult.ACCEPTED) {
                PushWakeResult.Staged(appendResult)
            } else {
                PushWakeResult.Dropped(DropReason.STAGING_REJECTED)
            }
        }
        var plaintext: ByteArray? = null
        try {
            plaintext = if (connectorDecrypted) {
                messageContent.copyOf()
            } else {
                val secrets = store.load(instance)
                    ?: return PushWakeResult.Dropped(DropReason.NO_SUBSCRIPTION_KEYS)
                try {
                    PushCrypto.decrypt(messageContent, secrets.uaPrivateScalar, secrets.effectiveUaPublic(), secrets.authSecret)
                } catch (_: Exception) {
                    return PushWakeResult.Dropped(DropReason.DECRYPT_FAILED)
                } finally {
                    secrets.wipe()
                }
            }
            val bytes = plaintext ?: return PushWakeResult.Dropped(DropReason.DECRYPT_FAILED)
            val ticket = try {
                PushTicket.decode(bytes)
            } catch (_: Exception) {
                return PushWakeResult.Dropped(DropReason.MALFORMED_TICKET)
            }
            val inviteDao = db.inviteDao()
            val verdict = runAtomicTicketCheck(db, inviteDao, ticket)
            return when (verdict) {
                is PushTicketVerdict.Rejected -> PushWakeResult.Dropped(DropReason.REJECTED_TICKET, verdict.code)
                PushTicketVerdict.Accepted -> when (ticket.kind) {
                    PushTicket.Kind.CALL_INVITE -> PushWakeResult.CallRingWake(
                        callSessionId = ticket.callSessionId!!.copyOf(),
                        originDeviceId = ticket.originDeviceId.copyOf(),
                        ticketId = ticket.ticketId.copyOf(),
                    )
                    else -> PushWakeResult.SyncWake(ticket.kind, ticket.originDeviceId.copyOf())
                }
            }
        } finally {
            plaintext?.fill(0)
        }
    }

    private fun runAtomicTicketCheck(db: SvakaDatabase, dao: InviteDao, ticket: PushTicket): PushTicketVerdict {
        val nowSec = wallNowSec()
        // Single blocking Room transaction guarantees check-then-insert is atomic under concurrency.
        var out: PushTicketVerdict = PushTicketVerdict.Rejected(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED)
        db.runInTransaction {
            val innerVerifier = PushTicketVerifier(
                isActiveRosterDevice = isActiveRosterDevice,
                isTicketSeen = { id -> dao.seenTicketCount(id) > 0 },
                markTicketSeen = { id, atMs -> dao.markPushTicketSeen(SeenPushTicketEntity(id, atMs)) },
            )
            out = innerVerifier.verifyAndConsume(ticket, nowSec, originTransportPubKey(ticket.originDeviceId) ?: ByteArray(32))
        }
        return out
    }

    data class StagedPushPayload(
        val instance: String,
        val connectorDecrypted: Boolean,
        val content: ByteArray,
    )

    companion object {
        const val MAX_TICKET_INPUT_BYTES = PushCrypto.MAX_BODY_LENGTH
        private const val STAGED_PUSH_TAG = "SVSP1"
        private val STAGED_FIELDS = setOf(1, 2, 3, 4)

        fun encodeStagedPush(instance: String, connectorDecrypted: Boolean, content: ByteArray): ByteArray =
            CanonicalCbor.encode(
                CborMapBuilder()
                    .put(1, STAGED_PUSH_TAG)
                    .put(2, instance)
                    .put(3, connectorDecrypted)
                    .put(4, content)
                    .build(),
            )

        fun decodeStagedPush(bytes: ByteArray): StagedPushPayload? = runCatching {
            val map = decodeCanonicalMap(bytes)
            map.requireFields(STAGED_FIELDS)
            if (map.text(1) != STAGED_PUSH_TAG) return@runCatching null
            val instance = map.text(2)
            val decrypted = (map.get(3UL) as? CborValue.Bool)?.value ?: return@runCatching null
            val content = map.bytes(4)
            StagedPushPayload(instance, decrypted, content)
        }.getOrNull()
    }
}
