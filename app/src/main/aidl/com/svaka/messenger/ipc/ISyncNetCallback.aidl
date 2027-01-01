package com.svaka.messenger.ipc;

interface ISyncNetCallback {
    void onDataChannelOpen(String sessionHandleId);
    void onDataFrame(String sessionHandleId, in byte[] frameBytes);
    void onDataChannelClosed(String sessionHandleId, int reasonCode);
    void onLocalSdpOrCandidate(String sessionHandleId, int kind, String text);
}
