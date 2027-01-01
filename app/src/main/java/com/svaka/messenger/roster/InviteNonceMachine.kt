package com.svaka.messenger.roster

/** Events delivered to the invite nonce state machine (§6.3.1). */
sealed interface InviteEvent {
    data object Consume : InviteEvent

    data object TimerExpired : InviteEvent

    data object CancelOrRegenerate : InviteEvent

    /** User tapped mismatch, back, or canceled the SAS comparison. */
    data object SasMismatchOrCancel : InviteEvent

    data class BootstrapHello(val nowUnixSec: Long) : InviteEvent

    /** HMAC mutual proof failed: burn nonce immediately (anti-online-guessing). */
    data object BootstrapProofFailed : InviteEvent

    /** Local attestation rejected the joiner; nonce stays usable for a retry within expiry. */
    data object AttestationFailed : InviteEvent

    data class VerifyAt(val nowUnixSec: Long) : InviteEvent
}

/** Result of applying an event: resulting state, whether a DB transition is required, error code. */
data class InviteStep(
    val state: InviteState,
    val changed: Boolean,
    val error: ErrorCode? = null,
)

/**
 * Pure single-use invite nonce state machine (productmap §6.3.1).
 * Terminal states (`CONSUMED`, `BURNED`, `EXPIRED`) never return to `ACTIVE`.
 */
object InviteNonceMachine {
    fun initial(nowUnixSec: Long, lifetimeSec: Long = QrInvite.MAX_LIFETIME_SEC): InviteState {
        require(lifetimeSec in 1..QrInvite.MAX_LIFETIME_SEC) { "invite lifetime must be 1..300 seconds" }
        require(nowUnixSec >= 0) { "negative clock" }
        return InviteState.ACTIVE
    }

    fun terminalError(state: InviteState): ErrorCode? = when (state) {
        InviteState.ACTIVE -> null
        InviteState.CONSUMED -> ErrorCode.INVITE_ALREADY_USED
        InviteState.BURNED -> ErrorCode.INVITE_NONCE_BURNED
        InviteState.EXPIRED -> ErrorCode.INVITE_EXPIRED
    }

    /**
     * @param current persisted state
     * @param event event to apply
     * @param expiryUnixSec invite expiry from QR (`issuedAt + <=300`)
     * @param skewSec tolerated clock skew before marking expired
     */
    fun apply(
        current: InviteState,
        event: InviteEvent,
        expiryUnixSec: Long,
        skewSec: Long = QrInvite.MAX_CLOCK_SKEW_SEC,
    ): InviteStep {
        require(skewSec in 0..QrInvite.MAX_CLOCK_SKEW_SEC) { "skew out of range" }
        if (current.isTerminal) {
            // Terminal states are absorbing; any subsequent attempt is rejected without side effects.
            return InviteStep(current, changed = false, error = terminalError(current))
        }
        return when (event) {
            is InviteEvent.TimerExpired ->
                InviteStep(InviteState.EXPIRED, changed = true, error = ErrorCode.INVITE_EXPIRED)

            is InviteEvent.CancelOrRegenerate ->
                InviteStep(InviteState.BURNED, changed = true, error = ErrorCode.INVITE_NONCE_BURNED)

            is InviteEvent.SasMismatchOrCancel ->
                InviteStep(InviteState.BURNED, changed = true, error = ErrorCode.SAS_MISMATCH_OR_CANCELLED)

            is InviteEvent.BootstrapProofFailed ->
                InviteStep(InviteState.BURNED, changed = true, error = ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED)

            is InviteEvent.AttestationFailed ->
                InviteStep(InviteState.ACTIVE, changed = false, error = ErrorCode.ATTESTATION_CHAIN_UNTRUSTED)

            is InviteEvent.BootstrapHello -> {
                if (event.nowUnixSec > expiryUnixSec + skewSec) {
                    InviteStep(InviteState.EXPIRED, changed = true, error = ErrorCode.INVITE_EXPIRED)
                } else {
                    InviteStep(InviteState.ACTIVE, changed = false, error = null)
                }
            }

            is InviteEvent.VerifyAt -> {
                if (event.nowUnixSec > expiryUnixSec + skewSec) {
                    InviteStep(InviteState.EXPIRED, changed = true, error = ErrorCode.INVITE_EXPIRED)
                } else {
                    InviteStep(InviteState.ACTIVE, changed = false, error = null)
                }
            }

            is InviteEvent.Consume -> {
                // The caller supplies the verification time through ConsumeAt or verifies separately.
                InviteStep(InviteState.CONSUMED, changed = true, error = null)
            }
        }
    }

    /** Atomic consume guarded by expiry check. */
    fun consumeAt(
        current: InviteState,
        nowUnixSec: Long,
        expiryUnixSec: Long,
        skewSec: Long = QrInvite.MAX_CLOCK_SKEW_SEC,
    ): InviteStep {
        val step = apply(current, InviteEvent.VerifyAt(nowUnixSec), expiryUnixSec, skewSec)
        if (step.state != InviteState.ACTIVE) return step
        return InviteStep(InviteState.CONSUMED, changed = true, error = null)
    }
}
