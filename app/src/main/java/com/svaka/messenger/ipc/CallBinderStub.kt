package com.svaka.messenger.ipc

import android.content.Context
import com.svaka.messenger.calls.AudioRoute
import com.svaka.messenger.calls.CallsForegroundService
import com.svaka.messenger.calls.WebRtcCallProcessEngine

/** Engine interface behind AIDL so pure validation/IPC tests use a fake engine (no WebRTC native libs). */
interface CallProcessEngine {
    fun startPeerSession(callSessionId: ByteArray, selfDeviceId: ByteArray, isVideo: Boolean, iceServersConfig: ByteArray): Int

    fun createOffer(callSessionId: ByteArray, peerDeviceId: ByteArray)

    fun createAnswer(callSessionId: ByteArray, peerDeviceId: ByteArray)

    fun applyRemoteSdp(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String)

    fun addRemoteIceCandidate(callSessionId: ByteArray, peerDeviceId: ByteArray, candidateJson: String)

    fun setMicrophoneMuted(callSessionId: ByteArray, muted: Boolean)

    fun setCameraEnabled(callSessionId: ByteArray, enabled: Boolean)

    fun switchCamera(callSessionId: ByteArray)

    fun setAudioRoute(route: AudioRoute)

    fun closePeer(callSessionId: ByteArray, peerDeviceId: ByteArray)

    fun shutdownCallSession(callSessionId: ByteArray)

    fun registerCallback(cb: ICallProcessCallback?)
}

/** AIDL Stub enforcing same-UID caller on EVERY method and strict size caps (§8.7). */
class CallBinderStub(
    private val context: Context,
    private val engine: CallProcessEngine,
    private val callingUidProvider: () -> Int = { android.os.Binder.getCallingUid() },
    private val onSessionStarted: (isVideo: Boolean) -> Unit = { isVideo ->
        (context as? CallsForegroundService)?.startCallForeground(isVideo)
    },
    private val onSessionOrPeerClosed: () -> Unit = {
        val svc = context as? CallsForegroundService
        if (svc != null) {
            val webRtcEngine = engine as? WebRtcCallProcessEngine
            if (webRtcEngine == null || webRtcEngine.activePeerCount() == 0) {
                svc.stopCallForegroundWhenIdle()
            }
        }
    },
) : ICallProcess.Stub() {
    override fun startPeerSession(callSessionId: ByteArray?, selfDeviceId: ByteArray?, isVideo: Boolean, iceServersConfig: ByteArray?): Int {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        IpcGate.requireExactBytes(selfDeviceId, 32, "selfDeviceId")
        if (iceServersConfig == null || iceServersConfig.size > IpcGate.MAX_CANDIDATE_BYTES) throw IllegalArgumentException("bad iceServersConfig")
        IpcGate.requireTotalBytes(callSessionId!!.size + selfDeviceId!!.size + iceServersConfig.size.toLong())
        val result = engine.startPeerSession(callSessionId, selfDeviceId, isVideo, iceServersConfig)
        if (result > 0) {
            onSessionStarted(isVideo)
        }
        return result
    }

    override fun createOffer(callSessionId: ByteArray?, peerDeviceId: ByteArray?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        IpcGate.requireExactBytes(peerDeviceId, 32, "peerDeviceId")
        engine.createOffer(callSessionId!!, peerDeviceId!!)
    }

    override fun createAnswer(callSessionId: ByteArray?, peerDeviceId: ByteArray?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        IpcGate.requireExactBytes(peerDeviceId, 32, "peerDeviceId")
        engine.createAnswer(callSessionId!!, peerDeviceId!!)
    }

    override fun applyRemoteSdp(callSessionId: ByteArray?, peerDeviceId: ByteArray?, sdpType: String?, sdp: String?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        IpcGate.requireExactBytes(peerDeviceId, 32, "peerDeviceId")
        IpcGate.requireBoundedUtf8(sdpType, 16, "sdpType")
        IpcGate.requireBoundedUtf8(sdp, IpcGate.MAX_SDP_BYTES, "sdp")
        IpcGate.requireTotalBytes(48L + sdpType!!.toByteArray().size + sdp!!.toByteArray().size)
        engine.applyRemoteSdp(callSessionId!!, peerDeviceId!!, sdpType, sdp)
    }

    override fun addRemoteIceCandidate(callSessionId: ByteArray?, peerDeviceId: ByteArray?, candidateJson: String?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        IpcGate.requireExactBytes(peerDeviceId, 32, "peerDeviceId")
        IpcGate.requireBoundedUtf8(candidateJson, IpcGate.MAX_CANDIDATE_BYTES, "candidateJson")
        engine.addRemoteIceCandidate(callSessionId!!, peerDeviceId!!, candidateJson!!)
    }

    override fun setMicrophoneMuted(callSessionId: ByteArray?, muted: Boolean) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        engine.setMicrophoneMuted(callSessionId!!, muted)
    }

    override fun setCameraEnabled(callSessionId: ByteArray?, enabled: Boolean) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        engine.setCameraEnabled(callSessionId!!, enabled)
    }

    override fun switchCamera(callSessionId: ByteArray?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        engine.switchCamera(callSessionId!!)
    }

    override fun setAudioRoute(route: Int) {
        IpcGate.enforceSelf(context, callingUidProvider())
        val parsedRoute = AudioRoute.fromWire(route) ?: throw IllegalArgumentException("unknown audio route $route")
        engine.setAudioRoute(parsedRoute)
    }

    override fun closePeer(callSessionId: ByteArray?, peerDeviceId: ByteArray?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        IpcGate.requireExactBytes(peerDeviceId, 32, "peerDeviceId")
        engine.closePeer(callSessionId!!, peerDeviceId!!)
        onSessionOrPeerClosed()
    }

    override fun shutdownCallSession(callSessionId: ByteArray?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireExactBytes(callSessionId, 16, "callSessionId")
        engine.shutdownCallSession(callSessionId!!)
        onSessionOrPeerClosed()
    }

    override fun registerCallback(cb: ICallProcessCallback?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        engine.registerCallback(cb)
    }
}
