package com.svaka.messenger.calls

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.ipc.CallProcessEngine
import com.svaka.messenger.ipc.ICallProcessCallback
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CallControllerTest {
    private class Node(seed: Int) {
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public).uncompressed
        val devId = P256.deviceId(pub)
        val memberId = ByteArray(16) { seed.toByte() }

        fun sign(m: ByteArray) = P256.signRaw(kp.private, m)
    }

    private val host = Node(1)
    private val peer = Node(2)
    private val outsider = Node(9)
    private val conversationId = ByteArray(16) { 0x55 }

    private class FakeEngine : CallProcessEngine {
        val calls = mutableListOf<String>()
        var createdOfferFor: ByteArray? = null
        var createdAnswerFor: ByteArray? = null
        var remoteSdp: String? = null
        val iceCandidates = mutableListOf<String>()

        override fun startPeerSession(callSessionId: ByteArray, selfDeviceId: ByteArray, isVideo: Boolean, iceServersConfig: ByteArray): Int {
            calls += "start"
            return 1
        }

        override fun createOffer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
            calls += "offer"
            createdOfferFor = peerDeviceId
        }

        override fun createAnswer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
            calls += "answer"
            createdAnswerFor = peerDeviceId
        }

        override fun applyRemoteSdp(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String) {
            calls += "remote:$sdpType"
            remoteSdp = sdp
        }

        override fun addRemoteIceCandidate(callSessionId: ByteArray, peerDeviceId: ByteArray, candidateJson: String) {
            iceCandidates += candidateJson
        }

        override fun setMicrophoneMuted(callSessionId: ByteArray, muted: Boolean) {
            calls += "mute:$muted"
        }

        override fun setCameraEnabled(callSessionId: ByteArray, enabled: Boolean) {
            calls += "camera:$enabled"
        }

        override fun switchCamera(callSessionId: ByteArray) = Unit

        override fun setAudioRoute(route: AudioRoute) = Unit

        override fun closePeer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
            calls += "close"
        }

        override fun shutdownCallSession(callSessionId: ByteArray) {
            calls += "shutdown"
        }

        override fun registerCallback(cb: ICallProcessCallback?) = Unit
    }

    private fun roster() = RosterStateView(
        listOf(
            RosterMemberView(host.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
            RosterMemberView(peer.memberId, MemberRole.MEMBER, MemberStatus.ACTIVE),
            RosterMemberView(outsider.memberId, MemberRole.MEMBER, MemberStatus.ACTIVE),
        ),
        listOf(
            RosterDeviceView(host.devId, host.memberId, host.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(peer.devId, peer.memberId, peer.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(outsider.devId, outsider.memberId, outsider.pub, DeviceStatus.ACTIVE),
        ),
        FamilyPolicy(1, 1, listOf(host.devId)),
        ByteArray(32) { 5 },
    )

    private data class Sent(val kind: AppEnvelopeKind, val body: ByteArray)

    private fun controllerFor(local: Node, engine: FakeEngine, sent: MutableList<Sent>, rings: MutableList<Boolean>): CallController =
        CallController(
            engineProvider = { engine },
            sendControl = { _, kind, body -> sent += Sent(kind, body) },
            localDeviceIdProvider = { local.devId },
            rosterProvider = { roster() },
            signByHost = { local.sign(it) },
            onIncomingRing = { _, _, isVideo -> rings += isVideo },
            clockSec = { 1_050L },
        )

    @Test
    fun outgoing_flow_sends_descriptor_offer_and_reaches_active_on_connected() {
        val engine = FakeEngine()
        val sent = mutableListOf<Sent>()
        val controller = controllerFor(host, engine, sent, mutableListOf())

        assertTrue(controller.startOutgoing(conversationId, peer.devId, isVideo = true))
        assertEquals(CallState.RINGING_OUT, controller.machine.value.state)
        assertEquals(AppEnvelopeKind.CALL_SESSION, sent.first().kind)
        val descriptor = CallSessionDescriptor.decode(sent.first().body)
        assertEquals(AuthorityVerdictTestHelper.allowed(), descriptor.admitReceiver(peer.devId, host.devId, roster(), 1_050L))
        assertTrue(engine.createdOfferFor!!.contentEquals(peer.devId))

        // Local offer description -> OFFER signal; ICE -> ICE_CANDIDATE signal.
        val sessionId = descriptor.callSessionId
        controller.onLocalDescription(sessionId, peer.devId, "offer", "v=0 offer")
        controller.onLocalIceCandidate(sessionId, peer.devId, """{"candidate":"x"}""")
        val signals = sent.filter { it.kind == AppEnvelopeKind.CALL_SIGNAL }.map { CallSignalPayload.decode(it.body) }
        assertEquals(listOf(CallSignalType.OFFER, CallSignalType.ICE_CANDIDATE), signals.map { it.type })
        assertTrue(signals.all { it.recipientDeviceId.contentEquals(peer.devId) })

        // Remote ANSWER -> CONNECTING; engine connected -> ACTIVE.
        val answer = CallSignalPayload(sessionId, host.devId, CallSignalType.ANSWER, "v=0 answer", "answer", null, null)
        controller.handleControl(peer.devId, AppEnvelopeKind.CALL_SIGNAL, answer.encode(), conversationId)
        assertEquals(CallState.CONNECTING, controller.machine.value.state)
        assertEquals("v=0 answer", engine.remoteSdp)
        controller.onPeerConnectionState(sessionId, peer.devId, 2, "connected")
        assertEquals(CallState.ACTIVE, controller.machine.value.state)

        controller.setMuted(true)
        assertTrue(engine.calls.contains("mute:true"))
        controller.hangup()
        assertEquals(CallState.IDLE, controller.machine.value.state)
        val lastSignal = sent.last { it.kind == AppEnvelopeKind.CALL_SIGNAL }
        assertEquals(CallSignalType.HANGUP, CallSignalPayload.decode(lastSignal.body).type)
    }

    @Test
    fun incoming_flow_rings_buffers_ice_and_answers_on_accept() {
        val engine = FakeEngine()
        val sent = mutableListOf<Sent>()
        val rings = mutableListOf<Boolean>()
        val controller = controllerFor(peer, engine, sent, rings)

        val descriptor = CallSessionDescriptor.createSigned(
            ByteArray(16) { 0x77 }, host.devId, CallMode.P2P_VIDEO, listOf(host.devId, peer.devId), nowUnixSec = 1_000L, ttlSec = 300,
        ) { host.sign(it) }
        controller.handleControl(host.devId, AppEnvelopeKind.CALL_SESSION, descriptor.encode(), conversationId)
        assertEquals(CallState.INCOMING_OFFER_RECEIVED, controller.machine.value.state)

        val offer = CallSignalPayload(descriptor.callSessionId, peer.devId, CallSignalType.OFFER, "v=0 offer", "offer", null, null)
        controller.handleControl(host.devId, AppEnvelopeKind.CALL_SIGNAL, offer.encode(), conversationId)
        assertEquals(listOf(true), rings)
        val earlyIce = CallSignalPayload(descriptor.callSessionId, peer.devId, CallSignalType.ICE_CANDIDATE, null, null, """{"candidate":"y"}""", null)
        controller.handleControl(host.devId, AppEnvelopeKind.CALL_SIGNAL, earlyIce.encode(), conversationId)
        assertTrue(engine.iceCandidates.isEmpty()) // buffered until accept

        assertTrue(controller.acceptIncoming())
        assertEquals(CallState.CONNECTING, controller.machine.value.state)
        assertTrue(engine.createdAnswerFor!!.contentEquals(host.devId))
        assertEquals(listOf("""{"candidate":"y"}"""), engine.iceCandidates)

        // Local answer description -> ANSWER signal to host.
        controller.onLocalDescription(descriptor.callSessionId, host.devId, "answer", "v=0 answer")
        val signals = sent.filter { it.kind == AppEnvelopeKind.CALL_SIGNAL }.map { CallSignalPayload.decode(it.body) }
        assertEquals(CallSignalType.ANSWER, signals.last().type)
        assertTrue(signals.last().recipientDeviceId.contentEquals(host.devId))
    }

    @Test
    fun outsider_session_and_misaddressed_signals_are_dropped() {
        val engine = FakeEngine()
        val sent = mutableListOf<Sent>()
        val controller = controllerFor(peer, engine, sent, mutableListOf())

        // Ghost host is not in the roster at all: Algorithm J admission must deny.
        val ghost = Node(10)
        val bad = CallSessionDescriptor.createSigned(
            ByteArray(16) { 0x78 }, ghost.devId, CallMode.P2P_AUDIO, listOf(ghost.devId, peer.devId), nowUnixSec = 1_000L, ttlSec = 300,
        ) { ghost.sign(it) }
        controller.handleControl(ghost.devId, AppEnvelopeKind.CALL_SESSION, bad.encode(), conversationId)
        // Hosted by outsider but sender is peer (not host) must also fail Algorithm J.
        assertEquals(CallState.IDLE, controller.machine.value.state)
        assertFalse(engine.calls.contains("start"))

        // Valid host descriptor, then a signal addressed to someone else is dropped.
        val descriptor = CallSessionDescriptor.createSigned(
            ByteArray(16) { 0x79 }, host.devId, CallMode.P2P_AUDIO, listOf(host.devId, peer.devId), nowUnixSec = 1_000L, ttlSec = 300,
        ) { host.sign(it) }
        controller.handleControl(host.devId, AppEnvelopeKind.CALL_SESSION, descriptor.encode(), conversationId)
        assertEquals(CallState.INCOMING_OFFER_RECEIVED, controller.machine.value.state)
        val misaddressed = CallSignalPayload(descriptor.callSessionId, outsider.devId, CallSignalType.OFFER, "v=0 offer", "offer", null, null)
        controller.handleControl(host.devId, AppEnvelopeKind.CALL_SIGNAL, misaddressed.encode(), conversationId)
        assertFalse(controller.acceptIncoming()) // no pending offer stored
    }

    private object AuthorityVerdictTestHelper {
        fun allowed() = com.svaka.messenger.roster.AuthorityVerdict.Allowed
    }
}
