package com.svaka.messenger.transport

/** Transport endpoint hints (productmap §8.1.3). */
enum class HintKind { LAN_IP, MANUAL_IP, HOTSPOT_IP }

data class PeerEndpointHint(val host: String, val port: Int, val kind: HintKind) {
    init {
        require(host.isNotBlank() && host.length <= 253 && !host.any { it.isWhitespace() }) { "invalid host hint" }
        require(port in 1..65535) { "port out of range" }
    }
}

enum class TransportType { LAN_TLS, REMOTE_DATA_CHANNEL, HOTSPOT_TLS }

/** Peer device descriptor with pinned TLS SPKI hash and cross-certified transport Ed25519 key. */
data class DeviceDescriptor(
    val deviceId: ByteArray,
    val host: String,
    val port: Int,
    val tlsSpkiSha256: ByteArray,
    val transportPublicKey32: ByteArray,
) {
    init {
        require(deviceId.size == 32) { "deviceId must be 32B" }
        require(tlsSpkiSha256.size == 32) { "tlsSpkiSha256 must be 32B" }
        require(transportPublicKey32.size == 32) { "transportPublicKey32 must be 32B" }
        PeerEndpointHint(host, port, HintKind.LAN_IP)
    }
}

interface PeerSession {
    val remoteDeviceId: ByteArray

    suspend fun sendFrame(frameBytes: ByteArray): Result<Unit>

    suspend fun close(): Unit
}

data class VerifiedPeerFrame(
    val originDeviceId: ByteArray,
    val payload: ByteArray,
)

interface PeerTransport {
    val transportType: TransportType

    suspend fun startListening(onFrame: suspend (VerifiedPeerFrame) -> Unit): Result<Unit>

    suspend fun connectTo(peer: DeviceDescriptor, timeoutMs: Long): Result<PeerSession>

    suspend fun closeAll(): Unit
}
