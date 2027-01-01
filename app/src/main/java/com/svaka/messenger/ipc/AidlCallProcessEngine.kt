package com.svaka.messenger.ipc

import com.svaka.messenger.calls.AudioRoute

/** [CallProcessEngine] forwards to the generated AIDL proxy of the isolated `:calls` process. */
class AidlCallProcessEngine(private val remote: ICallProcess) : CallProcessEngine {
    override fun startPeerSession(callSessionId: ByteArray, selfDeviceId: ByteArray, isVideo: Boolean, iceServersConfig: ByteArray): Int =
        remote.startPeerSession(callSessionId, selfDeviceId, isVideo, iceServersConfig)

    override fun createOffer(callSessionId: ByteArray, peerDeviceId: ByteArray) =
        remote.createOffer(callSessionId, peerDeviceId)

    override fun createAnswer(callSessionId: ByteArray, peerDeviceId: ByteArray) =
        remote.createAnswer(callSessionId, peerDeviceId)

    override fun applyRemoteSdp(callSessionId: ByteArray, peerDeviceId: ByteArray, sdpType: String, sdp: String) =
        remote.applyRemoteSdp(callSessionId, peerDeviceId, sdpType, sdp)

    override fun addRemoteIceCandidate(callSessionId: ByteArray, peerDeviceId: ByteArray, candidateJson: String) =
        remote.addRemoteIceCandidate(callSessionId, peerDeviceId, candidateJson)

    override fun setMicrophoneMuted(callSessionId: ByteArray, muted: Boolean) =
        remote.setMicrophoneMuted(callSessionId, muted)

    override fun setCameraEnabled(callSessionId: ByteArray, enabled: Boolean) =
        remote.setCameraEnabled(callSessionId, enabled)

    override fun switchCamera(callSessionId: ByteArray) = remote.switchCamera(callSessionId)

    override fun setAudioRoute(route: AudioRoute) = remote.setAudioRoute(route.wire)

    override fun closePeer(callSessionId: ByteArray, peerDeviceId: ByteArray) =
        remote.closePeer(callSessionId, peerDeviceId)

    override fun shutdownCallSession(callSessionId: ByteArray) =
        remote.shutdownCallSession(callSessionId)

    override fun registerCallback(cb: ICallProcessCallback?) = remote.registerCallback(cb)
}
