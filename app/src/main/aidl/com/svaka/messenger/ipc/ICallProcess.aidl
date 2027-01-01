package com.svaka.messenger.ipc;

import com.svaka.messenger.ipc.ICallProcessCallback;

interface ICallProcess {
    int startPeerSession(in byte[] callSessionId, in byte[] selfDeviceId, boolean isVideo, in byte[] iceServersConfig);
    void createOffer(in byte[] callSessionId, in byte[] peerDeviceId);
    void createAnswer(in byte[] callSessionId, in byte[] peerDeviceId);
    void applyRemoteSdp(in byte[] callSessionId, in byte[] peerDeviceId, String sdpType, String sdp);
    void addRemoteIceCandidate(in byte[] callSessionId, in byte[] peerDeviceId, String candidateJson);
    void setMicrophoneMuted(in byte[] callSessionId, boolean muted);
    void setCameraEnabled(in byte[] callSessionId, boolean enabled);
    void switchCamera(in byte[] callSessionId);
    void setAudioRoute(int route);
    void closePeer(in byte[] callSessionId, in byte[] peerDeviceId);
    void shutdownCallSession(in byte[] callSessionId);
    void registerCallback(ICallProcessCallback cb);
}
