package com.svaka.messenger.ipc;

import com.svaka.messenger.ipc.ISyncNetCallback;

interface ISyncNetProcess {
    void registerCallback(ISyncNetCallback cb);
    void startDataChannelSync(String sessionHandleId, in byte[] localDeviceId, in byte[] iceServersConfig);
    void applySignalingSdp(String sessionHandleId, String type, String sdp);
    void addIceCandidate(String sessionHandleId, String candidateJson);
    void sendDataFrame(String sessionHandleId, in byte[] frameBytes);
    void stopSession(String sessionHandleId);
}
