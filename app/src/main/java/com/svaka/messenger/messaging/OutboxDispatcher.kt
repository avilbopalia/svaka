package com.svaka.messenger.messaging

import com.svaka.messenger.data.db.MessagingDao
import com.svaka.messenger.data.db.OutboxEntity
import com.svaka.messenger.roster.ErrorCode

object OutboxTargetKind {
    const val DIRECT_DEVICE = 1
    const val RELAY_GROUP_FANOUT = 2
    const val RELAY_FANOUT_WITH_TARGETS = 3
}

sealed interface OutboxSendOutcome {
    /** Durable target device ack verified — only then is the outbox row cleared. */
    data object TargetAcked : OutboxSendOutcome

    /** Delivered to a family relay cache; sender keeps outbox item until target device ack. */
    data object RelayCacheConfirmed : OutboxSendOutcome

    data class Failed(val code: ErrorCode, val retryable: Boolean) : OutboxSendOutcome
}

data class OutboxDispatchReport(
    val attempted: Int,
    val targetAcked: Int,
    val relayCached: Int,
    val failed: Int,
    val expired: Int,
)

/**
 * Drain pass over due `outbox` rows (§6.3.3, Algorithm E). Outbox rows are deleted/acknowledged
 * only after durable target ack, never merely on relay cache receipt. `msgIdForOutbox` maps a
 * group-fanout message's outbox items to their logical `msgId` (null for non-message control items).
 */
class OutboxDispatcher(
    private val dao: MessagingDao,
    private val send: (OutboxEntity) -> OutboxSendOutcome,
    private val msgIdForOutbox: (OutboxEntity) -> ByteArray? = { null },
    private val lifetimeDays: Int = 14,
    private val batchLimit: Int = 50,
) {
    init {
        com.svaka.messenger.transport.RelayCachePolicy.validateOutboxLifetimeDays(lifetimeDays)
        require(batchLimit in 1..200)
    }

    fun runDue(nowMs: Long): OutboxDispatchReport {
        var acked = 0
        var cached = 0
        var failed = 0
        var expired = 0
        val items = dao.dueOutbox(nowMs, batchLimit)
        for (item in items) {
            if (OutboxStateMachine.isOutboxHardExpired(item.createdAtMs, nowMs, lifetimeDays)) {
                dao.cancelOutbox(item.outboxId)
                applyMessageEvent(item, OutboxEvent.HardExpiryReached)
                expired++
                continue
            }
            when (val outcome = send(item)) {
                OutboxSendOutcome.TargetAcked -> {
                    dao.ackOutbox(item.outboxId, nowMs)
                    applyMessageEvent(item, OutboxEvent.DeliveryAckVerified())
                    acked++
                }
                OutboxSendOutcome.RelayCacheConfirmed -> {
                    applyMessageEvent(item, OutboxEvent.RelayCachedConfirmed)
                    cached++
                }
                is OutboxSendOutcome.Failed -> {
                    val nextAttempt = if (outcome.retryable) {
                        nowMs + OutboxStateMachine.RetryBackoff.nextDelayMs(
                            item.attempts + 1,
                            item.targetDeliveryKey.fold(0L) { a, b -> a * 31 + (b.toInt() and 0xff) },
                        )
                    } else {
                        Long.MAX_VALUE // non-retryable (e.g. cert pin mismatch): await explicit user retry
                    }
                    dao.updateOutboxAttempt(item.outboxId, item.attempts + 1, nextAttempt, outcome.code.numeric)
                    failed++
                }
            }
        }
        return OutboxDispatchReport(items.size, acked, cached, failed, expired)
    }

    /** Explicit user cancel while still queued with no relay/target ack. */
    fun cancelPending(outboxId: ByteArray): Boolean {
        val row = dao.outboxById(outboxId) ?: return false
        val msgId = msgIdForOutbox(row) ?: return false
        val msg = dao.message(msgId) ?: return false
        if (row.ackedAtMs != null || row.cancelled != 0) return false
        val next = OutboxStateMachine.reduce(DeliveryState.fromWire(msg.deliveryState), OutboxEvent.CancelPending)
        if (!next.changed) return false
        dao.cancelOutbox(outboxId)
        dao.setDeliveryState(msgId, next.state.wire)
        return true
    }

    /** Explicit user retry of an EXPIRED_UNDELIVERED or non-retryable outbox row. */
    fun retryNow(outboxId: ByteArray, nowMs: Long): Boolean {
        val row = dao.outboxById(outboxId) ?: return false
        if (row.ackedAtMs != null || row.cancelled != 0) return false
        val msgId = msgIdForOutbox(row) ?: return false
        val msg = dao.message(msgId) ?: return false
        if (msg.deliveryState != DeliveryState.EXPIRED_UNDELIVERED.wire) return false
        dao.setDeliveryState(msgId, DeliveryState.QUEUED_LOCAL.wire)
        dao.updateOutboxAttempt(outboxId, 0, nowMs, null)
        return true
    }

    private fun applyMessageEvent(item: OutboxEntity, event: OutboxEvent) {
        val msgId = msgIdForOutbox(item) ?: return
        val msg = dao.message(msgId) ?: return
        if (msg.isOutgoing != 1) return
        val next = OutboxStateMachine.reduce(DeliveryState.fromWire(msg.deliveryState), event)
        if (next.changed) dao.setDeliveryState(msgId, next.state.wire)
    }

    private fun msgIdForOutbox(outboxId: ByteArray): ByteArray? =
        dao.outboxById(outboxId)?.let { msgIdForOutbox(it) }
}
