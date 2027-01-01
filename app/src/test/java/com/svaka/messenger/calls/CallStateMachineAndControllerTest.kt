package com.svaka.messenger.calls

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.ProtocolException
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.testutil.FakeCallProcessEngine
import com.svaka.messenger.testutil.TestHelpers
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CallStateMachineAndControllerTest {
    @Test
    fun stateMachineCoversFullCallLifecycleTimeoutsDtlsMismatchAndProcessDeath() {
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public).uncompressed
        val devA = P256.deviceId(pub)
        val devB = TestHelpers.deterministicBytes(32, 0x99)
        val participants = listOf(devA, devB).sortedWith(com.svaka.messenger.wire.UnsignedBytes.COMPARATOR)
        val session = CallSessionDescriptor.createSigned(
            callSessionId = TestHelpers.deterministicBytes(16, 0x10),
            hostDeviceId = devA,
            mode = CallMode.P2P_VIDEO,
            participantDeviceIds = participants,
            nowUnixSec = 1_700_000_000L,
            signByHostKeystore = { P256.signRaw(kp.private, it) },
        )

        // Incoming -> RingTimeout45s -> MISSED -> CleanupComplete -> IDLE
        val incoming = CallStateMachine.reduce(CallMachineState(), CallEvent.IncomingOfferAdmitted(session))
        assertEquals(CallState.INCOMING_OFFER_RECEIVED, incoming.next.state)
        val missed = CallStateMachine.reduce(incoming.next, CallEvent.RingTimeout45s)
        assertEquals(CallState.MISSED, missed.next.state)
        assertTrue(missed.effects.contains(CallSideEffect.PersistCallHistoryLocalOnly))
        val backToIdle = CallStateMachine.reduce(missed.next, CallEvent.CleanupComplete)
        assertEquals(CallState.IDLE, backToIdle.next.state)

        // Accept -> PeerConnected(fingerprintVerified=false) -> ENDED with DTLS mismatch
        val accepted = CallStateMachine.reduce(incoming.next, CallEvent.Accept)
        assertEquals(CallState.CONNECTING, accepted.next.state)
        val badDtls = CallStateMachine.reduce(accepted.next, CallEvent.PeerConnected(fingerprintVerified = false))
        assertEquals(CallState.ENDED, badDtls.next.state)
        assertTrue(badDtls.next.endReason!!.contains(ErrorCode.DTLS_FINGERPRINT_MISMATCH.symbol))

        // Accept -> Connected -> Hold -> Resume -> IceDisconnected -> IceFailed x2 -> ENDED
        val active = CallStateMachine.reduce(accepted.next, CallEvent.PeerConnected(fingerprintVerified = true))
        assertEquals(CallState.ACTIVE, active.next.state)
        val held = CallStateMachine.reduce(active.next, CallEvent.Hold)
        assertEquals(CallState.ON_HOLD, held.next.state)
        val resumed = CallStateMachine.reduce(held.next, CallEvent.Resume)
        assertEquals(CallState.ACTIVE, resumed.next.state)
        val reconnecting = CallStateMachine.reduce(resumed.next, CallEvent.IceDisconnected)
        assertEquals(CallState.RECONNECTING, reconnecting.next.state)
        val retry1 = CallStateMachine.reduce(reconnecting.next, CallEvent.IceFailed)
        assertEquals(CallState.RECONNECTING, retry1.next.state)
        assertEquals(1, retry1.next.iceRestartCount)
        val retry2 = CallStateMachine.reduce(retry1.next, CallEvent.IceFailed)
        assertEquals(CallState.ENDED, retry2.next.state)

        // ProcessDied -> abruptProcessDeath = true + NotifyRemoteProcessRestartHangup
        val died = CallStateMachine.reduce(active.next, CallEvent.ProcessDied)
        assertEquals(CallState.ENDED, died.next.state)
        assertTrue(died.next.abruptProcessDeath)
        assertTrue(died.effects.contains(CallSideEffect.NotifyRemoteProcessRestartHangup))

        // Media policy participant caps
        assertThrows(ProtocolException::class.java) {
            CallMediaPolicy.checkMeshInviteSize(CallMode.MESH_VIDEO, 5)
        }
        assertEquals(360, CallMediaPolicy.videoProfile(4, isVideo = true, isCellular = false).height)
        assertTrue(CallMediaPolicy.videoProfile(4, isVideo = true, isCellular = false, congested = true).degradedToAudioOnly)
    }

    @Test
    fun callControllerTeardownResetsMuteCameraHoldAndHandlesMalformedControlGracefully() {
        val kpA = P256.generateKeyPair()
        val kpB = P256.generateKeyPair()
        val pubA = P256.encode(kpA.public).uncompressed
        val pubB = P256.encode(kpB.public).uncompressed
        val devA = P256.deviceId(pubA)
        val devB = P256.deviceId(pubB)
        val memA = TestHelpers.deterministicBytes(16, 0x01)
        val memB = TestHelpers.deterministicBytes(16, 0x02)
        val roster = RosterStateView(
            members = listOf(
                RosterMemberView(memA, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(memB, MemberRole.MEMBER, MemberStatus.ACTIVE),
            ),
            devices = listOf(
                RosterDeviceView(devA, memA, pubA, DeviceStatus.ACTIVE),
                RosterDeviceView(devB, memB, pubB, DeviceStatus.ACTIVE),
            ),
            policy = FamilyPolicy(1, 1, listOf(devA)),
            genesisHash = TestHelpers.deterministicBytes(32, 0x03),
        )

        val fakeEngine = FakeCallProcessEngine()
        val sentControls = ArrayList<AppEnvelopeKind>()
        val controller = CallController(
            engineProvider = { fakeEngine },
            sendControl = { _, kind, _ -> sentControls += kind },
            localDeviceIdProvider = { devA },
            rosterProvider = { roster },
            signByHost = { P256.signRaw(kpA.private, it) },
            clockSec = { 1_700_000_000L },
        )

        val convId = TestHelpers.deterministicBytes(16, 0x11)
        assertTrue(controller.startOutgoing(convId, devB, isVideo = true))
        val sessionId = controller.machine.value.session!!.callSessionId
        assertEquals(CallState.RINGING_OUT, controller.machine.value.state)
        assertEquals(listOf(AppEnvelopeKind.CALL_SESSION), sentControls)

        // Mutate mute, camera, and quality
        controller.setMuted(true)
        controller.setCameraEnabled(false)
        assertTrue(controller.isMuted())
        assertFalse(controller.isCameraEnabled())

        controller.onQualityStats(
            sessionId,
            devB,
            CanonicalCbor.encode(CborMapBuilder().put(1, 50L).put(2, 0L).put(3, 4L).build()),
        )
        assertEquals("Good", controller.quality.value)

        // Malformed CALL_SIGNAL CBOR must be ignored without crashing
        controller.handleControl(devB, AppEnvelopeKind.CALL_SIGNAL, byteArrayOf(0x20), convId)
        assertEquals(CallState.RINGING_OUT, controller.machine.value.state)

        // Hangup -> teardown() must reset muted=false, cameraEnabled=true, quality=""
        controller.hangup()
        assertEquals(CallState.IDLE, controller.machine.value.state)
        assertNull(controller.machine.value.session)
        assertFalse(controller.isMuted())
        assertTrue(controller.isCameraEnabled())
        assertFalse(controller.isHeld())
        assertEquals("", controller.quality.value)
        assertTrue(controller.activePeerIds().isEmpty())
        assertTrue(fakeEngine.calls.contains("shutdownCallSession"))
    }
}
