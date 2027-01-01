package com.svaka.messenger.ipc

import android.content.Context

interface SyncNetProcessEngine {
    fun startDataChannelSync(sessionHandleId: String, localDeviceId: ByteArray, iceServersConfig: ByteArray)

    fun applySignalingSdp(sessionHandleId: String, type: String, sdp: String)

    fun addIceCandidate(sessionHandleId: String, candidateJson: String)

    fun sendDataFrame(sessionHandleId: String, frameBytes: ByteArray)

    fun stopSession(sessionHandleId: String)

    fun registerCallback(cb: ISyncNetCallback?)
}

class SyncNetBinderStub(
    private val context: Context,
    private val engine: SyncNetProcessEngine,
    private val flowWindow: SyncFlowWindow = SyncFlowWindow(),
    private val callingUidProvider: () -> Int = { android.os.Binder.getCallingUid() },
) : ISyncNetProcess.Stub() {
    override fun registerCallback(cb: ISyncNetCallback?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        engine.registerCallback(cb)
    }

    override fun startDataChannelSync(sessionHandleId: String?, localDeviceId: ByteArray?, iceServersConfig: ByteArray?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireSessionHandle(sessionHandleId)
        IpcGate.requireExactBytes(localDeviceId, 32, "localDeviceId")
        if (iceServersConfig == null || iceServersConfig.size > IpcGate.MAX_CANDIDATE_BYTES) throw IllegalArgumentException("bad iceServersConfig")
        engine.startDataChannelSync(sessionHandleId!!, localDeviceId!!, iceServersConfig)
    }

    override fun applySignalingSdp(sessionHandleId: String?, type: String?, sdp: String?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireSessionHandle(sessionHandleId)
        IpcGate.requireBoundedUtf8(type, 16, "type")
        IpcGate.requireBoundedUtf8(sdp, IpcGate.MAX_SDP_BYTES, "sdp")
        engine.applySignalingSdp(sessionHandleId!!, type!!, sdp!!)
    }

    override fun addIceCandidate(sessionHandleId: String?, candidateJson: String?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireSessionHandle(sessionHandleId)
        IpcGate.requireBoundedUtf8(candidateJson, IpcGate.MAX_CANDIDATE_BYTES, "candidateJson")
        engine.addIceCandidate(sessionHandleId!!, candidateJson!!)
    }

    override fun sendDataFrame(sessionHandleId: String?, frameBytes: ByteArray?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireSessionHandle(sessionHandleId)
        if (frameBytes == null || frameBytes.isEmpty() || frameBytes.size > IpcGate.MAX_FRAME_BYTES) {
            throw IllegalArgumentException("frameBytes must be 1..64 KB across Binder")
        }
        if (!flowWindow.tryAcquire(frameBytes.size)) {
            throw IllegalStateException("sync flow-control window full")
        }
        try {
            engine.sendDataFrame(sessionHandleId!!, frameBytes)
        } finally {
            // DataChannel.send copies frame into native buffer synchronously; bounded concurrent senders
            // are bounded by flowWindow while engine also checks DataChannel.bufferedAmount cap.
            flowWindow.release(frameBytes.size)
        }
    }

    override fun stopSession(sessionHandleId: String?) {
        IpcGate.enforceSelf(context, callingUidProvider())
        IpcGate.requireSessionHandle(sessionHandleId)
        engine.stopSession(sessionHandleId!!)
    }
}
