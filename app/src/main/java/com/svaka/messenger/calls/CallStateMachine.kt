package com.svaka.messenger.calls

import com.svaka.messenger.roster.ErrorCode

/** Call state machine states (`productmap.md` §8.10 + `MISSED` outcome for 45s incoming timeout). */
enum class CallState(val wire: Int) {
    IDLE(0),
    INCOMING_OFFER_RECEIVED(1),
    RINGING_OUT(2),
    CONNECTING(3),
    ACTIVE(4),
    ON_HOLD(5),
    RECONNECTING(6),
    ENDED(7),
    MISSED(8),
    ;

    val isActiveUi: Boolean get() = this != IDLE && this != ENDED && this != MISSED

    companion object {
        fun fromWire(value: Int): CallState = entries.firstOrNull { it.wire == value } ?: IDLE
    }
}

enum class AudioRoute(val wire: Int) {
    EARPIECE(0),
    SPEAKER(1),
    BLUETOOTH(2),
    WIRED(3),
    ;

    companion object {
        fun fromWire(value: Int): AudioRoute? = entries.firstOrNull { it.wire == value }
    }
}

sealed interface CallEvent {
    data object StartOutgoing : CallEvent

    data class IncomingOfferAdmitted(val callSession: CallSessionDescriptor) : CallEvent

    data object Accept : CallEvent

    data object Decline : CallEvent

    data object RingTimeout45s : CallEvent

    data object LocalCancel : CallEvent

    /** `fingerprintVerified` must be true to enter ACTIVE (E-6003 if false -> ENDED). */
    data class PeerConnected(val fingerprintVerified: Boolean) : CallEvent

    data object IceFailed : CallEvent

    data class PeerDecline(val reason: String) : CallEvent

    data object Hold : CallEvent

    data object Resume : CallEvent

    data object IceDisconnected : CallEvent

    data class PeerConnectionStateChanged(val connected: Boolean) : CallEvent

    data object Hangup : CallEvent

    data object RemoteEnd : CallEvent

    /** `:calls` Binder death or foreground process death (§8.7: UI shows CALL_ENDED_ABRUPTLY). */
    data object ProcessDied : CallEvent

    data object CleanupComplete : CallEvent
}

data class CallMachineState(
    val state: CallState = CallState.IDLE,
    val session: CallSessionDescriptor? = null,
    val endReason: String? = null,
    val iceRestartCount: Int = 0,
    val abruptProcessDeath: Boolean = false,
)

data class CallStepResult(val next: CallMachineState, val changed: Boolean, val effects: List<CallSideEffect> = emptyList())

sealed interface CallSideEffect {
    data object StartRingFgs : CallSideEffect

    data object StopRingFgs : CallSideEffect

    data class SendSignal(val type: CallSignalType, val reason: String? = null) : CallSideEffect

    data object NotifyRemoteProcessRestartHangup : CallSideEffect

    data object PersistCallHistoryLocalOnly : CallSideEffect

    data object StopCaptureAndForegroundService : CallSideEffect
}

/**
 * Pure §8.10 state machine reducer. Terminal `ENDED`/`MISSED` transitions emit `PersistCallHistoryLocalOnly`
 * (never Android `CallLog`) and media/foreground teardown effects.
 */
object CallStateMachine {
    const val RING_WINDOW_SEC = 45L
    const val ICE_CONNECT_GRACE_SEC = 20L
    const val MAX_ICE_RESTARTS = 1

    fun reduce(current: CallMachineState, event: CallEvent): CallStepResult {
        fun go(s: CallState, eff: List<CallSideEffect> = emptyList(), reason: String? = null, abrupt: Boolean = false) = CallStepResult(
            current.copy(state = s, endReason = reason, abruptProcessDeath = abrupt), changed = true, effects = eff,
        )

        fun end(reason: String, extra: List<CallSideEffect> = emptyList(), abrupt: Boolean = false) = CallStepResult(
            current.copy(state = CallState.ENDED, endReason = reason, abruptProcessDeath = abrupt),
            changed = current.state != CallState.ENDED,
            effects = if (current.state.isActiveUi || current.state == CallState.IDLE) {
                listOf(CallSideEffect.StopCaptureAndForegroundService, CallSideEffect.PersistCallHistoryLocalOnly) + extra
            } else {
                emptyList()
            },
        )

        if (current.state == CallState.ENDED || current.state == CallState.MISSED) {
            if (event == CallEvent.CleanupComplete) {
                return CallStepResult(CallMachineState(CallState.IDLE), changed = true)
            }
            return CallStepResult(current, changed = false)
        }

        return when (event) {
            CallEvent.StartOutgoing -> if (current.state == CallState.IDLE) {
                go(CallState.RINGING_OUT, listOf(CallSideEffect.StartRingFgs))
            } else {
                CallStepResult(current, false)
            }

            is CallEvent.IncomingOfferAdmitted -> if (current.state == CallState.IDLE) {
                CallStepResult(CallMachineState(CallState.INCOMING_OFFER_RECEIVED, session = event.callSession), true)
            } else {
                CallStepResult(current, false)
            }

            CallEvent.Accept -> if (current.state == CallState.INCOMING_OFFER_RECEIVED) {
                go(CallState.CONNECTING, listOf(CallSideEffect.StartRingFgs, CallSideEffect.SendSignal(CallSignalType.ACCEPT)))
            } else {
                CallStepResult(current, false)
            }

            CallEvent.Decline -> if (current.state == CallState.INCOMING_OFFER_RECEIVED) {
                end("declined", listOf(CallSideEffect.SendSignal(CallSignalType.DECLINE)))
            } else {
                CallStepResult(current, false)
            }

            CallEvent.RingTimeout45s -> when (current.state) {
                CallState.INCOMING_OFFER_RECEIVED -> CallStepResult(
                    current.copy(state = CallState.MISSED, endReason = "missed"),
                    changed = true,
                    effects = listOf(CallSideEffect.StopCaptureAndForegroundService, CallSideEffect.PersistCallHistoryLocalOnly),
                )
                CallState.RINGING_OUT -> end("ring_timeout", listOf(CallSideEffect.SendSignal(CallSignalType.HANGUP, "timeout")))
                else -> CallStepResult(current, false)
            }

            CallEvent.LocalCancel -> if (current.state == CallState.RINGING_OUT) {
                end("local_cancel", listOf(CallSideEffect.SendSignal(CallSignalType.HANGUP, "cancelled")))
            } else {
                CallStepResult(current, false)
            }

            is CallEvent.PeerConnected -> when {
                current.state != CallState.CONNECTING -> CallStepResult(current, false)
                !event.fingerprintVerified -> end(
                    "DTLS_FINGERPRINT_MISMATCH (${ErrorCode.DTLS_FINGERPRINT_MISMATCH.symbol})",
                    listOf(CallSideEffect.SendSignal(CallSignalType.HANGUP, "dtls_mismatch")),
                )
                else -> go(CallState.ACTIVE, listOf(CallSideEffect.StopRingFgs))
            }

            CallEvent.IceFailed -> when (current.state) {
                CallState.CONNECTING -> if (current.iceRestartCount < MAX_ICE_RESTARTS) {
                    CallStepResult(
                        current.copy(iceRestartCount = current.iceRestartCount + 1),
                        changed = true,
                    )
                } else {
                    end("ice_failure")
                }
                CallState.RECONNECTING -> if (current.iceRestartCount < MAX_ICE_RESTARTS) {
                    CallStepResult(current.copy(iceRestartCount = current.iceRestartCount + 1), changed = true)
                } else {
                    end("ice_reconnect_timeout")
                }
                else -> CallStepResult(current, false)
            }

            is CallEvent.PeerDecline -> if (current.state == CallState.RINGING_OUT || current.state == CallState.CONNECTING) {
                end("peer_decline:${event.reason.take(64)}")
            } else {
                CallStepResult(current, false)
            }

            CallEvent.Hold -> if (current.state == CallState.ACTIVE) go(CallState.ON_HOLD) else CallStepResult(current, false)

            CallEvent.Resume -> if (current.state == CallState.ON_HOLD) go(CallState.ACTIVE) else CallStepResult(current, false)

            CallEvent.IceDisconnected -> if (current.state == CallState.ACTIVE) {
                go(CallState.RECONNECTING)
            } else {
                CallStepResult(current, false)
            }

            is CallEvent.PeerConnectionStateChanged -> if (event.connected && current.state == CallState.RECONNECTING) {
                go(CallState.ACTIVE)
            } else {
                CallStepResult(current, false)
            }

            CallEvent.Hangup, CallEvent.RemoteEnd -> end(if (event == CallEvent.Hangup) "local_hangup" else "remote_end", listOf(CallSideEffect.SendSignal(CallSignalType.HANGUP)))

            CallEvent.ProcessDied -> end(
                // §8.7 exact user-facing reason for :calls process death.
                "Audio service interrupted",
                listOf(CallSideEffect.NotifyRemoteProcessRestartHangup),
                abrupt = true,
            )

            CallEvent.CleanupComplete -> CallStepResult(current, false)
        }
    }
}

/** Media profile defaults and hard mesh caps (FF-19, §8.10). */
object CallMediaPolicy {
    data class VideoProfile(val width: Int, val height: Int, val fps: Int, val simulcastEnabled: Boolean, val degradedToAudioOnly: Boolean = false)

    fun videoProfile(participantCount: Int, isVideo: Boolean, isCellular: Boolean, congested: Boolean = false): VideoProfile {
        require(participantCount in 1..6)
        if (!isVideo) return VideoProfile(0, 0, 0, false)
        val mode = if (participantCount == 2) CallMode.P2P_VIDEO else CallMode.MESH_VIDEO
        if (participantCount > mode.maxParticipants) {
            throw com.svaka.messenger.roster.ProtocolException(ErrorCode.CALL_PARTICIPANT_CAP, "participant count exceeds ${mode.maxParticipants}")
        }
        if (congested && participantCount >= 3) return VideoProfile(0, 0, 0, false, degradedToAudioOnly = true)
        return when {
            // Mesh 3-4 video participants cap outgoing streams to 360p.
            participantCount >= 3 -> VideoProfile(640, 360, 18, false)
            isCellular -> VideoProfile(960, 540, 20, false) // cellular cap 540p
            else -> VideoProfile(1280, 720, 28, false) // P2P Wi-Fi 720p, simulcast off
        }
    }

    fun checkMeshInviteSize(mode: CallMode, totalParticipantsIncludingHost: Int) {
        if (totalParticipantsIncludingHost > mode.maxParticipants) {
            throw com.svaka.messenger.roster.ProtocolException(ErrorCode.CALL_PARTICIPANT_CAP, "cap is ${mode.maxParticipants} total participants")
        }
    }
}
