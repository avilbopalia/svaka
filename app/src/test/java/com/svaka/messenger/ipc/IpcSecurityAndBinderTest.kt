package com.svaka.messenger.ipc

import android.content.Intent
import com.svaka.messenger.calls.CallsForegroundService
import com.svaka.messenger.testutil.FakeCallProcessEngine
import com.svaka.messenger.testutil.FakeSyncNetProcessEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class IpcSecurityAndBinderTest {
    @Test
    fun callAndSyncNetBinderStubsRejectCrossUidAndOversizedPayloads() {
        val app = RuntimeEnvironment.getApplication()
        val selfUid = app.applicationInfo.uid
        var callingUid = selfUid
        var fgStartedCount = 0
        var fgStoppedCount = 0

        val callEngine = FakeCallProcessEngine()
        val callStub = CallBinderStub(
            context = app,
            engine = callEngine,
            callingUidProvider = { callingUid },
            onSessionStarted = { fgStartedCount++ },
            onSessionOrPeerClosed = { fgStoppedCount++ },
        )

        val syncEngine = FakeSyncNetProcessEngine()
        val flowWindow = SyncFlowWindow(maxInFlightBytes = 1024)
        val syncStub = SyncNetBinderStub(
            context = app,
            engine = syncEngine,
            flowWindow = flowWindow,
            callingUidProvider = { callingUid },
        )

        val sessionId = ByteArray(16) { 1 }
        val devId = ByteArray(32) { 2 }

        // Same-UID succeeds & invokes FGS start/stop hooks
        assertEquals(1, callStub.startPeerSession(sessionId, devId, false, ByteArray(0)))
        assertEquals(1, fgStartedCount)
        callStub.shutdownCallSession(sessionId)
        assertEquals(1, fgStoppedCount)

        // Size caps enforced
        assertThrows(IllegalArgumentException::class.java) {
            callStub.startPeerSession(ByteArray(15), devId, false, ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            callStub.applyRemoteSdp(sessionId, devId, "offer", "x".repeat(IpcGate.MAX_SDP_BYTES + 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            syncStub.sendDataFrame("sess-1", ByteArray(IpcGate.MAX_FRAME_BYTES + 1))
        }
        assertThrows(IllegalArgumentException::class.java) {
            syncStub.sendDataFrame("sess-1", ByteArray(0))
        }

        // Flow window enforces cap and releases after send
        assertTrue(flowWindow.tryAcquire(900))
        assertThrows(IllegalStateException::class.java) {
            syncStub.sendDataFrame("sess-1", ByteArray(200))
        }
        flowWindow.release(900)
        syncStub.sendDataFrame("sess-1", ByteArray(200))
        assertEquals(1, syncEngine.sentFrames.size)
        assertEquals(0, flowWindow.inFlightBytes())

        // Cross-UID rejected on EVERY entry point
        callingUid = selfUid + 10_000
        assertThrows(SecurityException::class.java) {
            callStub.startPeerSession(sessionId, devId, false, ByteArray(0))
        }
        assertThrows(SecurityException::class.java) {
            callStub.createOffer(sessionId, devId)
        }
        assertThrows(SecurityException::class.java) {
            callStub.setMicrophoneMuted(sessionId, true)
        }
        assertThrows(SecurityException::class.java) {
            callStub.shutdownCallSession(sessionId)
        }
        assertThrows(SecurityException::class.java) {
            syncStub.startDataChannelSync("sess-1", devId, ByteArray(0))
        }
        assertThrows(SecurityException::class.java) {
            syncStub.sendDataFrame("sess-1", ByteArray(16))
        }
        assertThrows(SecurityException::class.java) {
            syncStub.stopSession("sess-1")
        }
    }

    @Test
    fun statsRateLimiterCapsEmissionAt4Hz() {
        var nowMs = 1_000L
        val limiter = StatsRateLimiter(minIntervalMs = 250L, monotonicMs = { nowMs })
        assertTrue(limiter.shouldEmit("peerA"))
        nowMs = 1_249L
        assertFalse(limiter.shouldEmit("peerA"))
        assertTrue(limiter.shouldEmit("peerB")) // independent per-peer tracking
        nowMs = 1_250L
        assertTrue(limiter.shouldEmit("peerA"))
    }

    @Test
    fun callsForegroundServiceStartsForegroundOnStartCommandAndStopsWhenIdle() {
        val controller = Robolectric.buildService(CallsForegroundService::class.java)
        val service = controller.create().get()
        val shadow = shadowOf(service)
        assertFalse(shadow.isLastForegroundNotificationAttached)

        controller.startCommand(0, 0)
        val startIntent = Intent(RuntimeEnvironment.getApplication(), CallsForegroundService::class.java).apply {
            putExtra(CallsForegroundService.EXTRA_IS_VIDEO, false)
        }
        service.onStartCommand(startIntent, 0, 1)
        assertTrue(shadow.isLastForegroundNotificationAttached)

        service.stopCallForegroundWhenIdle()
        assertTrue(shadow.isStoppedBySelf)
    }
}
