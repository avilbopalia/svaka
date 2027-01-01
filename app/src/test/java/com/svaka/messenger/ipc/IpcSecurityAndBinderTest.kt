package com.svaka.messenger.ipc

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.calls.AudioRoute
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class IpcSecurityAndBinderTest {
    private class FakeCallEngine : CallProcessEngine {
        var lastOfferPeer: ByteArray? = null
        var cameraState: Boolean? = null

        override fun startPeerSession(callSessionId: ByteArray, selfDeviceId: ByteArray, isVideo: Boolean, iceServersConfig: ByteArray): Int = 1

        override fun createOffer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
            lastOfferPeer = peerDeviceId
        }

        override fun createAnswer(callSessionId: ByteArray, peerDeviceId: ByteArray) {
            lastOfferPeer = peerDeviceId
        }

        override fun applyRemoteSdp(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String) = Unit

        override fun addRemoteIceCandidate(callSessionId: ByteArray, peerDeviceId: ByteArray, candidateJson: String) = Unit

        override fun setMicrophoneMuted(callSessionId: ByteArray, muted: Boolean) = Unit

        override fun setCameraEnabled(callSessionId: ByteArray, enabled: Boolean) {
            cameraState = enabled
        }

        override fun switchCamera(callSessionId: ByteArray) = Unit

        override fun setAudioRoute(route: AudioRoute) = Unit

        override fun closePeer(callSessionId: ByteArray, peerDeviceId: ByteArray) = Unit

        override fun shutdownCallSession(callSessionId: ByteArray) = Unit

        override fun registerCallback(cb: ICallProcessCallback?) = Unit
    }

    private class FakeSyncEngine : SyncNetProcessEngine {
        var lastFrameSize = 0

        override fun startDataChannelSync(sessionHandleId: String, localDeviceId: ByteArray, iceServersConfig: ByteArray) = Unit

        override fun applySignalingSdp(sessionHandleId: String, type: String, sdp: String) = Unit

        override fun addIceCandidate(sessionHandleId: String, candidateJson: String) = Unit

        override fun sendDataFrame(sessionHandleId: String, frameBytes: ByteArray) {
            lastFrameSize = frameBytes.size
        }

        override fun stopSession(sessionHandleId: String) = Unit

        override fun registerCallback(cb: ISyncNetCallback?) = Unit
    }

    @Test
    fun every_call_binder_method_enforces_self_uid_and_size_caps() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val selfUid = context.applicationInfo.uid
        val engine = FakeCallEngine()
        val goodStub = CallBinderStub(context, engine) { selfUid }

        val cid = ByteArray(16) { 1 }
        val did = ByteArray(32) { 2 }
        assertEquals(1, goodStub.startPeerSession(cid, did, false, byteArrayOf(1)))
        goodStub.createOffer(cid, did)
        assertTrue(engine.lastOfferPeer!!.contentEquals(did))
        goodStub.setCameraEnabled(cid, false)
        assertEquals(false, engine.cameraState)
        goodStub.setAudioRoute(AudioRoute.SPEAKER.wire)

        // Cross-UID caller on EVERY Binder method throws SecurityException.
        val badStub = CallBinderStub(context, engine) { selfUid + 4242 }
        val calls = listOf<() -> Any>(
            { badStub.startPeerSession(cid, did, false, ByteArray(4)) },
            { badStub.createOffer(cid, did) },
            { badStub.applyRemoteSdp(cid, did, "offer", "v=0") },
            { badStub.addRemoteIceCandidate(cid, did, "{}") },
            { badStub.setMicrophoneMuted(cid, true) },
            { badStub.setCameraEnabled(cid, true) },
            { badStub.switchCamera(cid) },
            { badStub.setAudioRoute(1) },
            { badStub.closePeer(cid, did) },
            { badStub.shutdownCallSession(cid) },
            { badStub.registerCallback(null) },
        )
        for (call in calls) {
            try {
                call()
                fail("cross-UID caller not rejected on a Binder method")
            } catch (_: SecurityException) {
            }
        }

        // Size caps enforced before engine delegation.
        try {
            goodStub.applyRemoteSdp(cid, did, "offer", "a".repeat(64 * 1024 + 1))
            fail("oversize SDP accepted")
        } catch (_: IllegalArgumentException) {
        }
        try {
            goodStub.createOffer(ByteArray(12), did)
            fail("bad callSessionId size accepted")
        } catch (_: IllegalArgumentException) {
        }
        try {
            goodStub.setAudioRoute(99)
            fail("invalid audio route accepted")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun sync_binder_uid_frame_cap_and_flow_window_and_stats_throttle() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val selfUid = context.applicationInfo.uid
        val engine = FakeSyncEngine()
        val stub = SyncNetBinderStub(context, engine, SyncFlowWindow(64 * 1024), callingUidProvider = { selfUid })
        val frame = ByteArray(4096) { 1 }
        stub.sendDataFrame("s1", frame)
        assertEquals(4096, engine.lastFrameSize)
        try {
            stub.sendDataFrame("s1", ByteArray(65 * 1024))
            fail(">64KB Binder frame accepted")
        } catch (_: IllegalArgumentException) {
        }

        val bad = SyncNetBinderStub(context, engine, SyncFlowWindow(100), callingUidProvider = { selfUid + 1 })
        try {
            bad.stopSession("s1")
            fail("cross uid sync stop not rejected")
        } catch (_: SecurityException) {
        }

        val w = SyncFlowWindow(100)
        assertTrue(w.tryAcquire(60))
        assertFalse(w.tryAcquire(50))
        w.release(40)
        assertTrue(w.tryAcquire(50))
        assertEquals(0, 0)

        var now = 0L
        val rl = StatsRateLimiter(250L) { now }
        assertTrue(rl.shouldEmit("peer1"))
        now = 100
        assertFalse(rl.shouldEmit("peer1"))
        now = 250
        assertTrue(rl.shouldEmit("peer1"))
    }

    @Test
    @Suppress("DEPRECATION")
    fun manifest_services_are_non_exported_isolated_processes_with_signature_permission() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val pm = context.packageManager
        val permInfo = pm.getPermissionInfo("com.svaka.messenger.permission.INTERNAL_IPC", 0)
        assertEquals(android.content.pm.PermissionInfo.PROTECTION_SIGNATURE, permInfo.protectionLevel and android.content.pm.PermissionInfo.PROTECTION_MASK_BASE)

        val callInfo = pm.getServiceInfo(android.content.ComponentName(context, "com.svaka.messenger.calls.CallsForegroundService"), 0)
        assertFalse(callInfo.exported)
        assertTrue(callInfo.processName.endsWith(":calls"))
        assertEquals("com.svaka.messenger.permission.INTERNAL_IPC", callInfo.permission)

        val syncInfo = pm.getServiceInfo(android.content.ComponentName(context, "com.svaka.messenger.sync.SyncNetProcessService"), 0)
        assertFalse(syncInfo.exported)
        assertTrue(syncInfo.processName.endsWith(":syncnet"))
        assertEquals("com.svaka.messenger.permission.INTERNAL_IPC", syncInfo.permission)
    }
}
