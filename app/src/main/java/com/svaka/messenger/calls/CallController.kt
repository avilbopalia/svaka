package com.svaka.messenger.calls

import com.svaka.messenger.ipc.CallProcessEngine
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.UnsignedBytes
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.uint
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
 * Supports 1:1 calls (P2P_AUDIO/P2P_VIDEO) and small mesh calls (MESH_AUDIO <=6, MESH_VIDEO <=4
 * total participants incl. host). In mesh mode every pair negotiates directly: the device with
 * the smaller unsigned deviceId creates the offer, the other answers.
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
    /** Urgent push ring tickets to invited devices (UnifiedPush CALL_INVITE, TTL 30s, high). */
    private val onSendCallPush: (callSessionId: ByteArray, targetDeviceIds: List<ByteArray>) -> Unit = { _, _ -> },
    private val clockSec: () -> Long = { System.currentTimeMillis() / 1000 },
    private val random: SecureRandom = SecureRandom(),
    private val iceServersConfig: ByteArray = ByteArray(0),
) {
    private val _machine = MutableStateFlow(CallMachineState())
    val machine: StateFlow<CallMachineState> = _machine.asStateFlow()

    private val _quality = MutableStateFlow("")

    /** Quality label from WebRTC stats: Good / Fair / Poor (empty until first report). */
    val quality: StateFlow<String> = _quality.asStateFlow()

    private val _audioRoute = MutableStateFlow(AudioRoute.EARPIECE)
    val audioRoute: StateFlow<AudioRoute> = _audioRoute.asStateFlow()

    private var activeConversationId: ByteArray? = null
    private var activePeers = ArrayList<ByteArray>()
    private val pendingOffers = HashMap<String, CallSignalPayload>()
    private val bufferedIce = HashMap<String, ArrayList<String>>()
    private val pushRungSessions = HashSet<String>()
    private var muted = false
    private var cameraEnabled = true
    private var held = false

    private fun peerKey(deviceId: ByteArray): String = deviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun isMesh(): Boolean = _machine.value.session?.mode?.isMesh == true

    private fun apply(event: CallEvent): List<CallSideEffect> {
        val result = CallStateMachine.reduce(_machine.value, event)
        if (result.changed) _machine.value = result.next
        return result.effects
    }

    private fun sendSignal(
        type: CallSignalType,
        sessionId: ByteArray,
        peerId: ByteArray,
        sdp: String? = null,
        sdpType: String? = null,
        candidateJson: String? = null,
        reason: String? = null,
    ) {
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
    fun startOutgoing(conversationId: ByteArray, peerDeviceId: ByteArray, isVideo: Boolean): Boolean =
        startCallInternal(conversationId, listOf(peerDeviceId), mesh = false, isVideo = isVideo)

    /** Starts a small mesh call to up to 3 video / 5 audio other devices (4/6 total incl. host). */
    @Synchronized
    fun startMeshOutgoing(conversationId: ByteArray, peerDeviceIds: List<ByteArray>, isVideo: Boolean): Boolean =
        startCallInternal(conversationId, peerDeviceIds, mesh = true, isVideo = isVideo)

    private fun startCallInternal(conversationId: ByteArray, peerDeviceIds: List<ByteArray>, mesh: Boolean, isVideo: Boolean): Boolean {
        val local = localDeviceIdProvider()
        val peers = peerDeviceIds.distinctBy { peerKey(it) }
        require(peers.isNotEmpty() && peers.all { it.size == 32 && !it.contentEquals(local) }) { "invalid peer device list" }
        if (_machine.value.state.isActiveUi) return false
        val mode = when {
            mesh && isVideo -> CallMode.MESH_VIDEO
            mesh -> CallMode.MESH_AUDIO
            isVideo -> CallMode.P2P_VIDEO
            else -> CallMode.P2P_AUDIO
        }
        val participants = (peers + local).sortedWith(UnsignedBytes.COMPARATOR)
        CallMediaPolicy.checkMeshInviteSize(mode, participants.size)
        val sessionId = ByteArray(16).also { random.nextBytes(it) }
        val descriptor = CallSessionDescriptor.createSigned(
            callSessionId = sessionId,
            hostDeviceId = local,
            mode = mode,
            participantDeviceIds = participants,
            nowUnixSec = clockSec(),
            signByHostKeystore = signByHost,
        )
        activeConversationId = conversationId.copyOf()
        activePeers = ArrayList(peers)
        _machine.value = _machine.value.copy(session = descriptor)
        _quality.value = ""
        val effects = apply(CallEvent.StartOutgoing)
        runEffects(effects, sessionId, peers.first())
        sendControl(conversationId, AppEnvelopeKind.CALL_SESSION, descriptor.encode())
        // Urgent UnifiedPush CALL_INVITE tickets wake locked/background devices to ring.
        runCatching { onSendCallPush(sessionId, peers) }
        val engine = engineProvider() ?: return true
        engine.startPeerSession(sessionId, local, isVideo, iceServersConfig)
        for (peer in peers) {
            if (mesh && UnsignedBytes.COMPARATOR.compare(local, peer) > 0) {
                // Pair offerer is the smaller deviceId; wait for its OFFER.
                continue
            }
            engine.createOffer(sessionId, peer)
        }
        onOutgoing(sessionId, peers.first(), isVideo)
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
        val local = localDeviceIdProvider()
        when (_machine.value.state) {
            CallState.RINGING_OUT -> {
                engine.startPeerSession(session.callSessionId, local, session.mode.isVideo, iceServersConfig)
                for (peer in activePeers) {
                    if (isMesh() && UnsignedBytes.COMPARATOR.compare(local, peer) > 0) continue
                    engine.createOffer(session.callSessionId, peer)
                }
                onOutgoing(session.callSessionId, activePeers.firstOrNull() ?: return, session.mode.isVideo)
            }

            CallState.CONNECTING -> negotiateAsAnswererOrOfferer(engine, session, local)

            else -> Unit
        }
    }

    private fun negotiateAsAnswererOrOfferer(engine: CallProcessEngine, session: CallSessionDescriptor, local: ByteArray) {
        engine.startPeerSession(session.callSessionId, local, session.mode.isVideo, iceServersConfig)
        for (peer in activePeers) {
            val key = peerKey(peer)
            val offer = pendingOffers[key]
            if (offer != null) {
                applyOfferAndAnswer(engine, session.callSessionId, peer, offer)
            } else if (isMesh() && UnsignedBytes.COMPARATOR.compare(local, peer) < 0) {
                engine.createOffer(session.callSessionId, peer)
            }
        }
    }

    private fun applyOfferAndAnswer(engine: CallProcessEngine, sessionId: ByteArray, peer: ByteArray, offer: CallSignalPayload) {
        val key = peerKey(peer)
        engine.applyRemoteSdp(sessionId, peer, offer.sdpType ?: "offer", offer.sdp ?: "")
        bufferedIce.remove(key)?.forEach { engine.addRemoteIceCandidate(sessionId, peer, it) }
        engine.createAnswer(sessionId, peer)
        pendingOffers.remove(key)
    }

    /** Accepts a ringing incoming call (UI button or Telecom answer). */
    @Synchronized
    fun acceptIncoming(): Boolean {
        if (_machine.value.state != CallState.INCOMING_OFFER_RECEIVED) return false
        val session = _machine.value.session ?: return false
        val primary = activePeers.firstOrNull() ?: return false
        val effects = apply(CallEvent.Accept)
        runEffects(effects, session.callSessionId, primary)
        val engine = engineProvider() ?: return true
        negotiateAsAnswererOrOfferer(engine, session, localDeviceIdProvider())
        return true
    }

    @Synchronized
    fun declineIncoming() {
        val session = _machine.value.session
        val peer = activePeers.firstOrNull()
        val effects = apply(CallEvent.Decline)
        if (session != null && peer != null) runEffects(effects, session.callSessionId, peer)
        teardown()
    }

    @Synchronized
    fun hangup() {
        val session = _machine.value.session
        val effects = apply(CallEvent.Hangup)
        if (session != null) {
            runEffects(effects, session.callSessionId, activePeers.firstOrNull() ?: ByteArray(32))
            val engine = engineProvider()
            for (peer in activePeers) {
                engine?.closePeer(session.callSessionId, peer)
            }
            engine?.shutdownCallSession(session.callSessionId)
        }
        teardown()
    }

    @Synchronized
    fun setMuted(value: Boolean) {
        muted = value
        val session = _machine.value.session ?: return
        engineProvider()?.setMicrophoneMuted(session.callSessionId, value || held)
    }

    @Synchronized
    fun setCameraEnabled(value: Boolean) {
        cameraEnabled = value
        val session = _machine.value.session ?: return
        engineProvider()?.setCameraEnabled(session.callSessionId, value)
    }

    /** Mid-call switch to audio-only: stops capture/releases camera in the `:calls` engine. */
    @Synchronized
    fun switchToAudioOnly() = setCameraEnabled(false)

    @Synchronized
    fun switchCamera() {
        val session = _machine.value.session ?: return
        engineProvider()?.switchCamera(session.callSessionId)
    }

    @Synchronized
    fun setAudioRoute(route: AudioRoute) {
        _audioRoute.value = route
        val session = _machine.value.session ?: return
        engineProvider()?.setAudioRoute(route)
    }

    @Synchronized
    fun hold() {
        if (_machine.value.state != CallState.ACTIVE) return
        apply(CallEvent.Hold)
        held = true
        val session = _machine.value.session ?: return
        engineProvider()?.setMicrophoneMuted(session.callSessionId, true)
    }

    @Synchronized
    fun resume() {
        if (_machine.value.state != CallState.ON_HOLD) return
        apply(CallEvent.Resume)
        held = false
        val session = _machine.value.session ?: return
        engineProvider()?.setMicrophoneMuted(session.callSessionId, muted)
    }

    /** Manual ICE restart: re-offer to every active peer (bounded by the state machine grace). */
    @Synchronized
    fun restartIce() {
        val session = _machine.value.session ?: return
        val engine = engineProvider() ?: return
        for (peer in activePeers) engine.createOffer(session.callSessionId, peer)
    }

    fun isMuted(): Boolean = muted

    fun isCameraEnabled(): Boolean = cameraEnabled

    fun isHeld(): Boolean = held

    fun activePeerIds(): List<ByteArray> = synchronized(this) { activePeers.map { it.copyOf() } }

    /** Push-driven ring: remember the session so the later MLS CALL_SESSION does not ring twice. */
    @Synchronized
    fun onPushCallWake(callSessionId: ByteArray, originDeviceId: ByteArray) {
        pushRungSessions += peerKey(callSessionId)
        // The push ticket has no descriptor; ring now with audio default. MLS CALL_SESSION
        // fills in descriptor/mode when the woken sync delivers it.
        if (_machine.value.state == CallState.IDLE) {
            onIncomingRing(callSessionId, originDeviceId, false)
        }
    }

    /** MLS entry point: admitted CALL_SESSION/CALL_SIGNAL envelopes for this device. */
    @Synchronized
    fun handleControl(senderDeviceId: ByteArray, kind: AppEnvelopeKind, bodyBytes: ByteArray, conversationId: ByteArray) {
        val local = localDeviceIdProvider()
        when (kind) {
            AppEnvelopeKind.CALL_SESSION -> {
                val descriptor = runCatching { CallSessionDescriptor.decode(bodyBytes) }.getOrNull() ?: return
                val verdict = descriptor.admitReceiver(local, senderDeviceId, rosterProvider(), clockSec())
                if (verdict is AuthorityVerdict.Denied) return
                if (_machine.value.state.isActiveUi) return
                activeConversationId = conversationId.copyOf()
                activePeers = ArrayList(descriptor.participantDeviceIds.filter { !it.contentEquals(local) })
                _machine.value = _machine.value.copy(session = descriptor)
                apply(CallEvent.IncomingOfferAdmitted(descriptor))
                if (pushRungSessions.remove(peerKey(descriptor.callSessionId)) == null) {
                    onIncomingRing(descriptor.callSessionId, senderDeviceId, descriptor.mode.isVideo)
                }
                scheduleRingTimeout(descriptor.callSessionId)
            }

            AppEnvelopeKind.CALL_SIGNAL -> {
                val payload = runCatching { CallSignalPayload.decode(bodyBytes) }.getOrNull() ?: return
                val descriptor = _machine.value.session ?: return
                if (!payload.callSessionId.contentEquals(descriptor.callSessionId)) return
                val verdict = descriptor.checkSignalDelivery(senderDeviceId, payload.recipientDeviceId, local, clockSec())
                if (verdict is AuthorityVerdict.Denied) return
                val key = peerKey(senderDeviceId)
                when (payload.type) {
                    CallSignalType.OFFER -> {
                        pendingOffers[key] = payload
                        if (!isMesh() && _machine.value.state == CallState.INCOMING_OFFER_RECEIVED) {
                            // 1:1 legacy flow: descriptor already rang; offer kept until accept.
                        } else if (_machine.value.state == CallState.CONNECTING || _machine.value.state == CallState.ACTIVE) {
                            // Mesh/simultaneous answer: answer any peer that offers to us.
                            negotiateOnePeer(senderDeviceId, payload)
                        }
                    }

                    CallSignalType.ANSWER -> {
                        if (_machine.value.state != CallState.RINGING_OUT &&
                            _machine.value.state != CallState.CONNECTING &&
                            _machine.value.state != CallState.ACTIVE
                        ) {
                            return
                        }
                        if (payload.sdpType != null && payload.sdpType != "answer") return
                        if (_machine.value.state == CallState.RINGING_OUT) {
                            _machine.value = _machine.value.copy(state = CallState.CONNECTING)
                        }
                        engineProvider()?.applyRemoteSdp(payload.callSessionId, senderDeviceId, payload.sdpType ?: "answer", payload.sdp ?: "")
                    }

                    CallSignalType.ICE_CANDIDATE -> {
                        val engine = engineProvider()
                        val candidate = payload.candidateJson ?: return
                        val peerConnected = _machine.value.state == CallState.CONNECTING || _machine.value.state == CallState.ACTIVE
                        if (engine == null || !peerConnected || pendingOffers.containsKey(key)) {
                            val buffered = bufferedIce.getOrPut(key) { ArrayList() }
                            if (buffered.size < MAX_BUFFERED_ICE) {
                                buffered += candidate
                            }
                        } else {
                            engine.addRemoteIceCandidate(payload.callSessionId, senderDeviceId, candidate)
                        }
                    }

                    CallSignalType.ACCEPT -> Unit

                    CallSignalType.DECLINE -> {
                        apply(CallEvent.PeerDecline(payload.reason ?: "declined"))
                        closeActiveEngineSession()
                        teardown()
                    }

                    CallSignalType.HANGUP -> {
                        if (activePeers.none { it.contentEquals(senderDeviceId) }) return
                        if (isMesh() && activePeers.size > 1) {
                            // Peer left the mesh call; close only that peer's connection.
                            val peer = activePeers.firstOrNull { it.contentEquals(senderDeviceId) }
                            if (peer != null) {
                                engineProvider()?.closePeer(descriptor.callSessionId, peer)
                                activePeers.remove(peer)
                            }
                        } else {
                            apply(CallEvent.RemoteEnd)
                            closeActiveEngineSession()
                            teardown()
                        }
                    }
                }
            }

            else -> Unit
        }
    }

    private fun negotiateOnePeer(peer: ByteArray, offer: CallSignalPayload) {
        val session = _machine.value.session ?: return
        val engine = engineProvider() ?: return
        engine.startPeerSession(session.callSessionId, localDeviceIdProvider(), session.mode.isVideo, iceServersConfig)
        applyOfferAndAnswer(engine, session.callSessionId, peer, offer)
    }

    // ---- `:calls` engine callback entry points (Binder threads) ----

    @Synchronized
    fun onLocalDescription(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String) {
        if (_machine.value.session?.callSessionId?.contentEquals(callSessionId) != true) return
        if (activePeers.none { it.contentEquals(peerDeviceId) }) return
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
        if (activePeers.none { it.contentEquals(peerDeviceId) }) return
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
            5 -> if (!isMesh()) apply(CallEvent.RemoteEnd) else Unit
            else -> Unit
        }
        if (!_machine.value.state.isActiveUi) teardown()
    }

    /** Quality label from `:calls` WebRTC stats CBOR `{1: rttMs, 2: lossPct, 3: jitterMs}`. */
    @Synchronized
    fun onQualityStats(callSessionId: ByteArray, peerDeviceId: ByteArray, statsCbor: ByteArray) {
        if (_machine.value.session?.callSessionId?.contentEquals(callSessionId) != true) return
        if (activePeers.none { it.contentEquals(peerDeviceId) }) return
        val map = runCatching { CanonicalCbor.decodeCanonical(statsCbor).asMap() }.getOrNull() ?: return
        val rtt = runCatching { map.uint(1).toLong() }.getOrDefault(0L)
        val loss = runCatching { map.uint(2).toLong() }.getOrDefault(0L)
        _quality.value = when {
            rtt <= 150 && loss <= 2 -> "Good"
            rtt <= 400 && loss <= 5 -> "Fair"
            else -> "Poor"
        }
    }

    @Synchronized
    fun onProcessDied() {
        apply(CallEvent.ProcessDied)
        teardown()
    }

    /** Schedules the 45 s ring timeout so an admitted but unanswered call cannot pin the controller. */
    private fun scheduleRingTimeout(callSessionId: ByteArray) {
        Thread {
            try {
                Thread.sleep(45_000L)
            } catch (_: InterruptedException) {
                return@Thread
            }
            synchronized(this@CallController) {
                val session = _machine.value.session ?: return@synchronized
                if (!session.callSessionId.contentEquals(callSessionId)) return@synchronized
                if (_machine.value.state != CallState.INCOMING_OFFER_RECEIVED) return@synchronized
                apply(CallEvent.RingTimeout45s)
                if (!_machine.value.state.isActiveUi) teardown()
            }
        }.apply {
            isDaemon = true
            name = "svaka-ring-timeout"
        }.start()
    }

    private companion object {
        const val MAX_BUFFERED_ICE = 256
    }

    private fun closeActiveEngineSession() {
        val session = _machine.value.session ?: return
        val engine = engineProvider() ?: return
        for (peer in activePeers) engine.closePeer(session.callSessionId, peer)
        engine.shutdownCallSession(session.callSessionId)
    }

    /** Remote revocation/member removal must stop any active media for the affected device. */
    @Synchronized
    fun onDeviceRevoked(deviceId: ByteArray) {
        if (activePeers.none { it.contentEquals(deviceId) }) return
        val session = _machine.value.session ?: return
        val engine = engineProvider()
        if (isMesh() && activePeers.size > 1) {
            val peer = activePeers.firstOrNull { it.contentEquals(deviceId) }
            if (peer != null) {
                engine?.closePeer(session.callSessionId, peer)
                activePeers.remove(peer)
            }
            if (activePeers.isEmpty()) {
                apply(CallEvent.RemoteEnd)
                closeActiveEngineSession()
                teardown()
            }
        } else {
            apply(CallEvent.RemoteEnd)
            closeActiveEngineSession()
            teardown()
        }
    }

    private fun teardown() {
        pendingOffers.clear()
        bufferedIce.clear()
        activePeers.clear()
        activeConversationId = null
        muted = false
        cameraEnabled = true
        held = false
        if (_machine.value.state == CallState.ENDED || _machine.value.state == CallState.MISSED) {
            val effects = apply(CallEvent.CleanupComplete)
            runEffects(effects, ByteArray(16), ByteArray(32))
            _machine.value = CallMachineState()
        }
        _quality.value = ""
    }
}
