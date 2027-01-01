package com.svaka.messenger.calls

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CallDomainAndStateTest {
    private class Node(seed: Int) {
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public).uncompressed
        val devId = P256.deviceId(pub)
        val memberId = ByteArray(16) { seed.toByte() }

        fun sign(m: ByteArray) = P256.signRaw(kp.private, m)
    }

    private val host = Node(1)
    private val p2 = Node(2)
    private val p3 = Node(3)
    private val p4 = Node(4)
    private val outsider = Node(9)

    private fun roster() = RosterStateView(
        listOf(
            RosterMemberView(ByteArray(16) { 1 }, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
            RosterMemberView(ByteArray(16) { 2 }, MemberRole.MEMBER, MemberStatus.ACTIVE),
            RosterMemberView(ByteArray(16) { 3 }, MemberRole.MEMBER, MemberStatus.ACTIVE),
            RosterMemberView(ByteArray(16) { 4 }, MemberRole.MEMBER, MemberStatus.ACTIVE),
            RosterMemberView(ByteArray(16) { 9 }, MemberRole.MEMBER, MemberStatus.ACTIVE),
        ),
        listOf(
            RosterDeviceView(host.devId, ByteArray(16) { 1 }, host.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(p2.devId, ByteArray(16) { 2 }, p2.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(p3.devId, ByteArray(16) { 3 }, p3.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(p4.devId, ByteArray(16) { 4 }, p4.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(outsider.devId, ByteArray(16) { 9 }, outsider.pub, DeviceStatus.ACTIVE),
        ),
        FamilyPolicy(1, 1, listOf(host.devId)),
        ByteArray(32) { 5 },
    )

    private fun session(mode: CallMode = CallMode.MESH_VIDEO, parts: List<ByteArray> = listOf(host.devId, p2.devId, p3.devId, p4.devId)) =
        CallSessionDescriptor.createSigned(
            ByteArray(16) { 0x77 }, host.devId, mode, parts, nowUnixSec = 1_000L, ttlSec = 300,
        ) { host.sign(it) }

    @Test
    fun algorithm_j_admission_caps_signature_and_expiry_and_signal_routing() {
        val s = session()
        assertEquals(4, s.participantDeviceIds.size) // includes host
        assertTrue(s.participantDeviceIds.any { it.contentEquals(host.devId) })
        val r = roster()
        assertEquals(AuthorityVerdict.Allowed, s.admitReceiver(p2.devId, host.devId, r, 1_050L))
        assertEquals(AuthorityVerdict.Allowed, s.admitReceiver(host.devId, host.devId, r, 1_050L))

        // Uninvited member is not admitted (E-6001 silent ignore at caller).
        val uninvited = s.admitReceiver(outsider.devId, host.devId, r, 1_050L)
        assertTrue(uninvited is AuthorityVerdict.Denied && (uninvited as AuthorityVerdict.Denied).code == ErrorCode.CALL_SESSION_NOT_ADMITTED)

        // MLS sender != host rejected even with valid signature (non-host leaf tried to relay).
        val nonHostSender = s.admitReceiver(p2.devId, p2.devId, r, 1_050L)
        assertTrue(nonHostSender is AuthorityVerdict.Denied)

        // Tampered participant list signature fails verification.
        val tampered = CallSessionDescriptor(
            s.callSessionId, s.hostDeviceId, s.mode, listOf(host.devId, outsider.devId, p3.devId).sortedWith(com.svaka.messenger.wire.UnsignedBytes.COMPARATOR),
            s.admissionExpiryUnixSec, s.protocolVersion, s.codecPolicyId, s.hostSignature,
        )
        assertTrue(tampered.admitReceiver(outsider.devId, host.devId, r, 1_050L) is AuthorityVerdict.Denied)

        // Expired or unbounded window rejected.
        assertTrue(s.admitReceiver(p2.devId, host.devId, r, 1_300L) is AuthorityVerdict.Denied)
        val longWindow = CallSessionDescriptor(
            s.callSessionId, s.hostDeviceId, s.mode, s.participantDeviceIds, 5_000L,
            s.protocolVersion, s.codecPolicyId, s.hostSignature,
        )
        assertTrue(longWindow.admitReceiver(p2.devId, host.devId, r, 1_050L) is AuthorityVerdict.Denied)

        // Video mesh >4 participants cap (host + 4 = 5) throws E-6002 policy / constructor reject.
        try {
            CallMediaPolicy.checkMeshInviteSize(CallMode.MESH_VIDEO, 5)
            fail("5 video mesh accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.CALL_PARTICIPANT_CAP, e.error)
        }
        assertEquals(6, CallMode.MESH_AUDIO.maxParticipants)
        CallMediaPolicy.checkMeshInviteSize(CallMode.MESH_AUDIO, 6)

        // Signal routing requires explicit recipient == own and listed sender.
        assertEquals(AuthorityVerdict.Allowed, s.checkSignalDelivery(p2.devId, p3.devId, p3.devId, 1_050L))
        assertTrue(s.checkSignalDelivery(p2.devId, p4.devId, p3.devId, 1_050L) is AuthorityVerdict.Denied)
        assertTrue(s.checkSignalDelivery(outsider.devId, p3.devId, p3.devId, 1_050L) is AuthorityVerdict.Denied)

        // CallSignalPayload canonical roundtrip + fingerprint helpers.
        val offer = CallSignalPayload(s.callSessionId, p3.devId, CallSignalType.OFFER, "v=0\r\n", "offer", null, null)
        assertEquals(offer.sdp, CallSignalPayload.decode(offer.encode()).sdp)
        assertEquals(CallSignalType.OFFER, CallSignalPayload.decode(offer.encode()).type)

        val fp = (1..32).joinToString(":") { "%02X".format(it) }
        val sdp = "v=0\r\na=fingerprint:sha-256 $fp\r\n"
        assertEquals(listOf(fp), DtlsFingerprints.extractSha256FromSdp(sdp))
        assertTrue(DtlsFingerprints.fingerprintsMatch(fp.lowercase(), fp))
        assertTrue(DtlsFingerprints.isFingerprintPresentInSdp(fp.replace(":", ""), sdp))
        assertFalse(DtlsFingerprints.fingerprintsMatch(fp, "AA:" + fp.drop(3)))
        assertFalse(DtlsFingerprints.fingerprintsMatch("not-a-fp", fp))
    }

    private fun fail(msg: String): Nothing = throw AssertionError(msg)

    @Test
    fun call_state_machine_section_8_10_transitions_and_dtls_and_process_death() {
        val sm = CallStateMachine
        val ring = sm.reduce(CallMachineState(), CallEvent.StartOutgoing).next
        assertEquals(CallState.RINGING_OUT, ring.state)

        // Ring timeout 45s incoming -> MISSED, outgoing -> ENDED.
        val incoming = sm.reduce(CallMachineState(), CallEvent.IncomingOfferAdmitted(session(CallMode.P2P_AUDIO, listOf(host.devId, p2.devId)))).next
        assertEquals(CallState.INCOMING_OFFER_RECEIVED, incoming.state)
        assertEquals(CallState.MISSED, sm.reduce(incoming, CallEvent.RingTimeout45s).next.state)
        assertEquals(CallState.ENDED, sm.reduce(ring, CallEvent.RingTimeout45s).next.state)

        // Accept -> CONNECTING; decline emits decline signal and stops media.
        val connecting = sm.reduce(incoming, CallEvent.Accept).next
        assertEquals(CallState.CONNECTING, connecting.state)
        val dec = sm.reduce(incoming, CallEvent.Decline)
        assertEquals(CallState.ENDED, dec.next.state)
        assertTrue(dec.effects.any { it is CallSideEffect.SendSignal && it.type == CallSignalType.DECLINE })

        // DTLS unverified never enters ACTIVE -> ENDED with DTLS mismatch reason.
        val dtlsFail = sm.reduce(connecting, CallEvent.PeerConnected(fingerprintVerified = false))
        assertEquals(CallState.ENDED, dtlsFail.next.state)
        assertTrue(dtlsFail.next.endReason!!.contains("DTLS_FINGERPRINT_MISMATCH"))

        val active = sm.reduce(connecting, CallEvent.PeerConnected(true)).next
        assertEquals(CallState.ACTIVE, active.state)
        assertEquals(CallState.ON_HOLD, sm.reduce(active, CallEvent.Hold).next.state)
        assertEquals(CallState.ACTIVE, sm.reduce(CallMachineState(CallState.ON_HOLD), CallEvent.Resume).next.state)

        // Reconnect once -> ACTIVE; terminal process death -> exact reason and abrupt flag.
        val recon = sm.reduce(active, CallEvent.IceDisconnected).next
        assertEquals(CallState.RECONNECTING, recon.state)
        assertEquals(CallState.ACTIVE, sm.reduce(recon, CallEvent.PeerConnectionStateChanged(true)).next.state)
        val died = sm.reduce(active, CallEvent.ProcessDied)
        assertEquals(CallState.ENDED, died.next.state)
        assertEquals("Audio service interrupted", died.next.endReason)
        assertTrue(died.next.abruptProcessDeath)
        assertTrue(died.effects.contains(CallSideEffect.NotifyRemoteProcessRestartHangup))
        assertEquals(CallState.IDLE, sm.reduce(died.next, CallEvent.CleanupComplete).next.state)

        // Media profiles.
        assertEquals(1280, CallMediaPolicy.videoProfile(2, true, isCellular = false).width)
        assertEquals(540, CallMediaPolicy.videoProfile(2, true, isCellular = true).height)
        assertEquals(360, CallMediaPolicy.videoProfile(4, true, isCellular = false).height)
        assertFalse(CallMediaPolicy.videoProfile(2, true, isCellular = false).simulcastEnabled)
        assertTrue(CallMediaPolicy.videoProfile(3, true, isCellular = false, congested = true).degradedToAudioOnly)
    }
}
