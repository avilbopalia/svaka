package com.svaka.messenger.ipc;

interface ICallProcessCallback {
    void onLocalIceCandidate(in byte[] callSessionId, in byte[] peerDeviceId, String candidateJson);
    void onLocalDescriptionCreated(in byte[] callSessionId, in byte[] peerDeviceId, String sdpType, String sdp);
    void onPeerConnectionState(in byte[] callSessionId, in byte[] peerDeviceId, int state, String detail);
    void onQualityStats(in byte[] callSessionId, in byte[] peerDeviceId, in byte[] statsCbor);
    void onForegroundServiceStateChanged(boolean active, boolean isCamera);
}
