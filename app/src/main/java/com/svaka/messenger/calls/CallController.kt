package com.svaka.messenger.calls

import com.svaka.messenger.ipc.CallProcessEngine
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.RosterStateView
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.SecureRandom

/**
 * Main-process call orchestration (FF-19): drives [CallStateMachine], sends/receives MLS
 * `CALL_SESSION`/`CALL_SIGNAL` envelopes, and forwards SDP/ICE to the isolated `:calls`
 * engine over Binder. Media never touches this process. All entry points are synchronized:
 * engine callbacks arrive on Binder threads, MLS signals on the MLS dispatcher.
 *
 * Engine `:calls` state codes (WebRtcCallProcessEngine): 2=connected, 3=disconnected,
 * 4=failed, 5=closed.
 */
class CallController(
    private val engineProvider: () -> CallProcessEngine?,
    private val sendControl: (conversationId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray) -> Unit,
    private val localDeviceIdProvider: () -> ByteArray,
    private val rosterProvider: () -> RosterStateView,
    private val signByHost: (ByteArray) -> ByteArray,
    /** Invoked when an incoming call should ring (Telecom incoming connection). */
    private val onIncomingRing: (callSessionId: ByteArray, peerDeviceId: ByteArray, isVideo: Boolean) -> Unit = { _, _, _ -> },
    /** Invoked when an outgoing call starts (Telecom outgoing connection). */
    private val onOutgoing: (callSessionId: ByteArray, peerDeviceId: ByteArray, isVideo: Boolean) -> Unit = { _, _, _ -> },
    private val clockSec: () -> Long = { System.currentTimeMillis() / 1000 },
    private val random: SecureRandom = SecureRandom(),
    private val iceServersConfig: ByteArray = ByteArray(0),
) {
    private val _machine = MutableStateFlow(CallMachineState())
    val machine: StateFlow<CallMachineState> = _machine.asStateFlow()

    private var activeConversationId: ByteArray? = null
    private var activePeerId: ByteArray? = null
    private var pendingOffer: CallSignalPayload? = null
    private val bufferedIce = ArrayList<String>()
    private var muted = false
    private var cameraEnabled = true

    private fun apply(event: CallEvent): List<CallSideEffect> {
        val result = CallStateMachine.reduce(_machine.value, event)
        if (result.changed) _machine.value = result.next
        return result.effects
    }

    private fun sendSignal(type: CallSignalType, sessionId: ByteArray, peerId: ByteArray, sdp: String? = null, sdpType: String? = null, candidateJson: String? = null, reason: String? = null) {
        val conv = activeConversationId ?: return
        val payload = CallSignalPayload(sessionId, peerId, type, sdp, sdpType, candidateJson, reason)
        sendControl(conv, AppEnvelopeKind.CALL_SIGNAL, payload.encode())
    }

    private fun runEffects(effects: List<CallSideEffect>, sessionId: ByteArray, peerId: ByteArray) {
        for (effect in effects) {
            if (effect is CallSideEffect.SendSignal) {
                sendSignal(effect.type, sessionId, peerId, reason = effect.reason)
            }
        }
    }

    /** Starts a 1:1 outgoing call: signed session descriptor + offer via the `:calls` engine. */
    @Synchronized
    fun startOutgoing(conversationId: ByteArray, peerDeviceId: ByteArray, isVideo: Boolean): Boolean {
        val local = localDeviceIdProvider()
        require(peerDeviceId.size == 32 && !peerDeviceId.contentEquals(local)) { "invalid peer device" }
        if (_machine.value.state.isActiveUi) return false
        val sessionId = ByteArray(16).also { random.nextBytes(it) }
        val mode = if (isVideo) CallMode.P2P_VIDEO else CallMode.P2P_AUDIO
        val descriptor = CallSessionDescriptor.createSigned(
            callSessionId = sessionId,
            hostDeviceId = local,
            mode = mode,
            participantDeviceIds = listOf(local, peerDeviceId),
            nowUnixSec = clockSec(),
            signByHostKeystore = signByHost,
        )
        activeConversationId = conversationId.copyOf()
        activePeerId = peerDeviceId.copyOf()
        _machine.value = _machine.value.copy(session = descriptor)
        val effects = apply(CallEvent.StartOutgoing)
        runEffects(effects, sessionId, peerDeviceId)
        sendControl(conversationId, AppEnvelopeKind.CALL_SESSION, descriptor.encode())
        val engine = engineProvider() ?: return true
        engine.startPeerSession(sessionId, local, isVideo, iceServersConfig)
        engine.createOffer(sessionId, peerDeviceId)
        onOutgoing(sessionId, peerDeviceId, isVideo)
        return true
    }

    /**
     * Called when the `:calls` Binder engine becomes available (it binds lazily, so an
     * outgoing offer or an accepted incoming answer may still be waiting for it).
     */
    @Synchronized
    fun onEngineReady() {
        val engine = engineProvider() ?: return
        val session = _machine.value.session ?: return
        val peer = activePeerId ?: return
        when (_machine.value.state) {
            CallState.RINGING_OUT -> {
                engine.startPeerSession(session.callSessionId, localDeviceIdProvider(), session.mode.isVideo, iceServersConfig)
                engine.createOffer(session.callSessionId, peer)
                onOutgoing(session.callSessionId, peer, session.mode.isVideo)
            }

            CallState.CONNECTING -> {
                val offer = pendingOffer ?: return
                engine.startPeerSession(session.callSessionId, localDeviceIdProvider(), session.mode.isVideo, iceServersConfig)
                engine.applyRemoteSdp(session.callSessionId, peer, offer.sdpType ?: "offer", offer.sdp ?: "")
                for (candidate in bufferedIce) engine.addRemoteIceCandidate(session.callSessionId, peer, candidate)
                bufferedIce.clear()
                engine.createAnswer(session.callSessionId, peer)
                pendingOffer = null
            }

            else -> Unit
        }
    }

    /** Accepts a ringing incoming call (UI button or Telecom answer). */
    @Synchronized
    fun acceptIncoming(): Boolean {
        if (_machine.value.state != CallState.INCOMING_OFFER_RECEIVED) return false
        val session = _machine.value.session ?: return false
        val peer = activePeerId ?: return false
        val offer = pendingOffer ?: return false
        val effects = apply(CallEvent.Accept)
        runEffects(effects, session.callSessionId, peer)
        val engine = engineProvider() ?: return true
        engine.startPeerSession(session.callSessionId, localDeviceIdProvider(), session.mode.isVideo, iceServersConfig)
        engine.applyRemoteSdp(session.callSessionId, peer, offer.sdpType ?: "offer", offer.sdp ?: "")
        for (candidate in bufferedIce) engine.addRemoteIceCandidate(session.callSessionId, peer, candidate)
        bufferedIce.clear()
        engine.createAnswer(session.callSessionId, peer)
        pendingOffer = null
        return true
    }

    @Synchronized
    fun declineIncoming() {
        val session = _machine.value.session
        val peer = activePeerId
        val effects = apply(CallEvent.Decline)
        if (session != null && peer != null) runEffects(effects, session.callSessionId, peer)
        teardown()
    }

    @Synchronized
    fun hangup() {
        val session = _machine.value.session
        val peer = activePeerId
        val effects = apply(CallEvent.Hangup)
        if (session != null && peer != null) {
            runEffects(effects, session.callSessionId, peer)
            engineProvider()?.closePeer(session.callSessionId, peer)
            engineProvider()?.shutdownCallSession(session.callSessionId)
        }
        teardown()
    }

    @Synchronized
    fun setMuted(value: Boolean) {
        muted = value
        val session = _machine.value.session ?: return
        engineProvider()?.setMicrophoneMuted(session.callSessionId, value)
    }

    @Synchronized
    fun setCameraEnabled(value: Boolean) {
        cameraEnabled = value
        val session = _machine.value.session ?: return
        engineProvider()?.setCameraEnabled(session.callSessionId, value)
    }

    fun isMuted(): Boolean = muted

    fun isCameraEnabled(): Boolean = cameraEnabled

    /** MLS entry point: admitted CALL_SESSION/CALL_SIGNAL envelopes for this device. */
    @Synchronized
    fun handleControl(senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray) {
        val local = localDeviceIdProvider()
        when (kind) {
            AppEnvelopeKind.CALL_SESSION -> {
                val descriptor = runCatching { CallSessionDescriptor.decode(bodyBytes) }.getOrNull() ?: return
                val verdict = descriptor.admitReceiver(local, senderDeviceId, rosterProvider(), clockSec())
                if (verdict is AuthorityVerdict.Denied) return
                activeConversationId = conversationId.copyOf()
                activePeerId = senderDeviceId.copyOf()
                apply(CallEvent.IncomingOfferAdmitted(descriptor))
            }

            AppEnvelopeKind.CALL_SIGNAL -> {
                val payload = runCatching { CallSignalPayload.decode(bodyBytes) }.getOrNull() ?: return
                val descriptor = _machine.value.session ?: return
                if (!payload.callSessionId.contentEquals(descriptor.callSessionId)) return
                val verdict = descriptor.checkSignalDelivery(senderDeviceId, payload.recipientDeviceId, local, clockSec())
                if (verdict is AuthorityVerdict.Denied) return
                when (payload.type) {
                    CallSignalType.OFFER -> {
                        pendingOffer = payload
                        activePeerId = senderDeviceId.copyOf()
                        onIncomingRing(descriptor.callSessionId, senderDeviceId, descriptor.mode.isVideo)
                    }

                    CallSignalType.ANSWER -> {
                        // Outgoing ringing -> connecting (reducer has no RINGING_OUT->CONNECTING event).
                        if (_machine.value.state == CallState.RINGING_OUT) {
                            _machine.value = _machine.value.copy(state = CallState.CONNECTING)
                        }
                        engineProvider()?.applyRemoteSdp(payload.callSessionId, senderDeviceId, payload.sdpType ?: "answer", payload.sdp ?: "")
                    }

                    CallSignalType.ICE_CANDIDATE -> {
                        val engine = engineProvider()
                        val candidate = payload.candidateJson ?: return
                        if (engine == null || _machine.value.state == CallState.INCOMING_OFFER_RECEIVED) {
                            bufferedIce += candidate
                        } else {
                            engine.addRemoteIceCandidate(payload.callSessionId, senderDeviceId, candidate)
                        }
                    }

                    CallSignalType.ACCEPT -> Unit // answer SDP follows in ANSWER; ringing stops via CONNECTING

                    CallSignalType.DECLINE -> {
                        apply(CallEvent.PeerDecline(payload.reason ?: "declined"))
                        teardown()
                    }

                    CallSignalType.HANGUP -> {
                        apply(CallEvent.RemoteEnd)
                        teardown()
                    }
                }
            }

            else -> Unit
        }
    }

    // ---- `:calls` engine callback entry points (Binder threads) ----

    @Synchronized
    fun onLocalDescription(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String) {
        if (_machine.value.session?.callSessionId?.contentEquals(callSessionId) != true) return
        if (!peerDeviceId.contentEquals(activePeerId)) return
        val type = when (sdpType) {
            "offer" -> CallSignalType.OFFER
            "answer" -> CallSignalType.ANSWER
            else -> return
        }
        sendSignal(type, callSessionId, peerDeviceId, sdp = sdp, sdpType = sdpType)
    }

    @Synchronized
    fun onLocalIceCandidate(callSessionId: ByteArray, peerDeviceId: ByteArray, candidateJson: String) {
        if (_machine.value.session?.callSessionId?.contentEquals(callSessionId) != true) return
        sendSignal(CallSignalType.ICE_CANDIDATE, callSessionId, peerDeviceId, candidateJson = candidateJson)
    }

    @Synchronized
    fun onPeerConnectionState(callSessionId: ByteArray, peerDeviceId: ByteArray, state: Int, detail: String) {
        if (_machine.value.session?.callSessionId?.contentEquals(callSessionId) != true) return
        val active = activePeerId
        if (active != null && !peerDeviceId.contentEquals(active)) return
        when (state) {
            2 -> {
                val verified = detail == "connected"
                if (_machine.value.state == CallState.CONNECTING) {
                    apply(CallEvent.PeerConnected(fingerprintVerified = verified))
                } else if (_machine.value.state == CallState.RECONNECTING) {
                    apply(CallEvent.PeerConnectionStateChanged(connected = true))
                }
            }

            3 -> apply(CallEvent.IceDisconnected)
            4 -> apply(CallEvent.IceFailed)
            5 -> apply(CallEvent.RemoteEnd)
            else -> Unit
        }
        if (!_machine.value.state.isActiveUi) teardown()
    }

    @Synchronized
    fun onProcessDied() {
        apply(CallEvent.ProcessDied)
        teardown()
    }

    private fun teardown() {
        pendingOffer = null
        bufferedIce.clear()
        activePeerId = null
        activeConversationId = null
        if (_machine.value.state == CallState.ENDED || _machine.value.state == CallState.MISSED) {
            val effects = apply(CallEvent.CleanupComplete)
            runEffects(effects, ByteArray(16), ByteArray(32))
            _machine.value = CallMachineState()
        }
    }
}
