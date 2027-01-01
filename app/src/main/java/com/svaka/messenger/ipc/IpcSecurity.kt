package com.svaka.messenger.ipc

import android.content.Context
import android.os.Binder

object IpcGate {
    const val INTERNAL_PERMISSION = "com.svaka.messenger.permission.INTERNAL_IPC"
    const val MAX_TRANSACTION_BYTES = 256 * 1024
    const val MAX_SDP_BYTES = 64 * 1024
    const val MAX_CANDIDATE_BYTES = 64 * 1024
    const val MAX_FRAME_BYTES = 64 * 1024
    const val MAX_STATS_CBOR_BYTES = 64 * 1024

    fun enforceCallerIsSelf(callingUid: Int, selfUid: Int) {
        if (callingUid != selfUid) throw SecurityException("cross-UID IPC call rejected")
    }

    /** First statement of every Binder Stub method. Never logs raw UID externally. */
    fun enforceSelf(context: Context, callingUid: Int = Binder.getCallingUid()) {
        enforceCallerIsSelf(callingUid, context.applicationInfo.uid)
    }

    fun requireExactBytes(value: ByteArray?, size: Int, name: String) {
        if (value == null || value.size != size) throw IllegalArgumentException("$name must be $size bytes")
    }

    fun requireBoundedUtf8(value: String?, maxBytes: Int, name: String) {
        if (value == null || value.toByteArray(Charsets.UTF_8).size > maxBytes) throw IllegalArgumentException("$name exceeds $maxBytes bytes")
    }

    fun requireSessionHandle(id: String?) {
        if (id.isNullOrBlank() || id.length > 64) throw IllegalArgumentException("invalid sessionHandleId")
    }

    fun requireTotalBytes(totalBytes: Long) {
        if (totalBytes > MAX_TRANSACTION_BYTES) throw IllegalArgumentException("IPC transaction exceeds 256 KB cap")
    }
}

/** Per-peer rate limiter for `onQualityStats` callback emission (≤4 Hz per peer = 250 ms interval). */
class StatsRateLimiter(
    private val minIntervalMs: Long = 250L,
    private val monotonicMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private val lastEmitMs = HashMap<String, Long>()

    @Synchronized
    fun shouldEmit(peerKeyHex: String): Boolean {
        val now = monotonicMs()
        val prev = lastEmitMs[peerKeyHex]
        if (prev != null && now - prev < minIntervalMs) return false
        lastEmitMs[peerKeyHex] = now
        return true
    }
}

/** Bounded byte-count flow window for `:syncnet` DataChannel send buffering. */
class SyncFlowWindow(private val maxInFlightBytes: Int = 512 * 1024) {
    private var inFlight = 0

    init {
        require(maxInFlightBytes > 0)
    }

    @Synchronized
    fun tryAcquire(bytes: Int): Boolean {
        if (bytes <= 0) return false
        if (inFlight + bytes > maxInFlightBytes) return false
        inFlight += bytes
        return true
    }

    @Synchronized
    fun release(bytes: Int) {
        inFlight = maxOf(0, inFlight - maxOf(0, bytes))
    }

    @Synchronized
    fun inFlightBytes(): Int = inFlight
}
