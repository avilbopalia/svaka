package com.svaka.messenger.messaging

/**
 * Outgoing message delivery state machine (§6.3.3) and Algorithm E outbox expiry policy.
 * `DELIVERED` never regresses to `CACHED_RELAY`; `SEEN` is computed only when read receipts enabled.
 */
enum class DeliveryState(val wire: Int, val isTerminal: Boolean = false) {
    DRAFT_LOCAL(0),
    QUEUED_LOCAL(1),
    CACHED_RELAY(2),
    DELIVERED(3),
    SEEN(4),
    CANCELLED_LOCAL(5, true),
    PURGED(6, true),
    EXPIRED_UNDELIVERED(7),
    ;

    companion object {
        fun fromWire(value: Int): DeliveryState = entries.firstOrNull { it.wire == value }
            ?: throw IllegalArgumentException("unknown delivery state $value")
    }
}

sealed interface OutboxEvent {
    data object Send : OutboxEvent

    /** Relay cache confirmed receipt; ignored for UI label once DELIVERED/SEEN. */
    data object RelayCachedConfirmed : OutboxEvent

    /** Verified delivery ack from recipient. [countsTowardDelivery] is false for own other devices unless policy enables. */
    data class DeliveryAckVerified(val countsTowardDelivery: Boolean = true) : OutboxEvent

    data class ReadAckVerified(val readReceiptsEnabled: Boolean) : OutboxEvent

    data object CancelPending : OutboxEvent

    data object HardExpiryReached : OutboxEvent

    data object DeleteForEveryoneOrTimer : OutboxEvent
}

data class OutboxTransitionResult(val state: DeliveryState, val changed: Boolean, val tombstoneMarked: Boolean = false)

object OutboxStateMachine {
    fun reduce(current: DeliveryState, event: OutboxEvent): OutboxTransitionResult {
        if (current == DeliveryState.CANCELLED_LOCAL || current == DeliveryState.PURGED) {
            return OutboxTransitionResult(current, changed = false)
        }
        return when (event) {
            OutboxEvent.Send -> if (current == DeliveryState.DRAFT_LOCAL) {
                OutboxTransitionResult(DeliveryState.QUEUED_LOCAL, true)
            } else {
                OutboxTransitionResult(current, false)
            }

            OutboxEvent.RelayCachedConfirmed -> when (current) {
                DeliveryState.QUEUED_LOCAL -> OutboxTransitionResult(DeliveryState.CACHED_RELAY, true)
                // Monotonic guard: DELIVERED/SEEN never regress to CACHED_RELAY.
                else -> OutboxTransitionResult(current, false)
            }

            is OutboxEvent.DeliveryAckVerified -> {
                if (!event.countsTowardDelivery) return OutboxTransitionResult(current, false)
                when (current) {
                    DeliveryState.QUEUED_LOCAL, DeliveryState.CACHED_RELAY ->
                        OutboxTransitionResult(DeliveryState.DELIVERED, true)
                    else -> OutboxTransitionResult(current, false)
                }
            }

            is OutboxEvent.ReadAckVerified -> {
                if (event.readReceiptsEnabled && current == DeliveryState.DELIVERED) {
                    OutboxTransitionResult(DeliveryState.SEEN, true)
                } else {
                    OutboxTransitionResult(current, false)
                }
            }

            OutboxEvent.CancelPending -> if (current == DeliveryState.QUEUED_LOCAL) {
                OutboxTransitionResult(DeliveryState.CANCELLED_LOCAL, true)
            } else {
                OutboxTransitionResult(current, false)
            }

            OutboxEvent.HardExpiryReached -> when (current) {
                DeliveryState.QUEUED_LOCAL, DeliveryState.CACHED_RELAY ->
                    OutboxTransitionResult(DeliveryState.EXPIRED_UNDELIVERED, true)
                else -> OutboxTransitionResult(current, false)
            }

            OutboxEvent.DeleteForEveryoneOrTimer -> OutboxTransitionResult(
                DeliveryState.PURGED,
                changed = current != DeliveryState.PURGED,
                tombstoneMarked = true,
            )
        }
    }

    fun isOutboxHardExpired(createdAtMs: Long, nowMs: Long, lifetimeDays: Int = 14): Boolean {
        com.svaka.messenger.transport.RelayCachePolicy.validateOutboxLifetimeDays(lifetimeDays)
        return nowMs - createdAtMs >= lifetimeDays * 24L * 3600L * 1000L
    }

    /** Bounded exponential backoff with deterministic ±20% jitter derived from attempt+seed. */
    object RetryBackoff {
        private val BASE_MS = longArrayOf(5_000, 15_000, 60_000, 300_000, 900_000, 1_800_000)
        const val CAP_MS = 2L * 3_600_000L

        fun nextDelayMs(attemptCount: Int, attemptSeed: Long): Long {
            require(attemptCount >= 1) { "attemptCount starts at 1" }
            val base = if (attemptCount <= BASE_MS.size) BASE_MS[attemptCount - 1] else CAP_MS
            val spread = base / 5
            val normalized = (Math.floorMod(attemptSeed * 31L + attemptCount * 1_000_003L, (2 * spread + 1).toInt())).toLong()
            val jittered = base - spread + normalized
            return jittered.coerceIn(1_000L, CAP_MS)
        }
    }
}
