package com.svaka.messenger.transport

import java.util.ArrayDeque

/** Admission outcome for [RelayCacheStore.offer]. */
sealed interface RelayAdmission {
    data object Accepted : RelayAdmission

    data object RejectedExpired : RelayAdmission

    data object RejectedRateLimited : RelayAdmission

    data object RejectedQuota : RelayAdmission

    data object RejectedDuplicate : RelayAdmission
}

/**
 * Bounded in-memory peer relay cache (productmap §6.2 / Algorithm E defaults):
 * 100 MB global cap, per-origin 20 MB/hour sliding window + 500 envelopes/minute burst,
 * 72h TTL clamp (via [RelayEnvelope.clampedExpiryUnixSec]). Eviction is oldest-first and
 * advances each origin's sequence floor contiguously ([RelayCachePolicy.advanceFloorAfterEviction])
 * so TTL-evicted sequences are never re-requested forever. This is the production-peer quota
 * enforcement point for LAN sync intake: unverified/expired envelopes never enter the cache.
 */
class RelayCacheStore(
    private val clockSec: () -> Long,
    private val maxCacheBytes: Long = RelayCachePolicy.MAX_CACHE_BYTES,
    private val perOriginBytesPerHour: Long = DEFAULT_PER_ORIGIN_BYTES_PER_HOUR,
    private val burstEnvelopesPerMinute: Int = DEFAULT_BURST_PER_MINUTE,
) {
    private data class Entry(val envelope: RelayEnvelope, val sizeBytes: Long, val storedAtSec: Long)

    private data class Usage(val atSec: Long, val sizeBytes: Long)

    private val lock = Any()
    private val entriesByHash = LinkedHashMap<String, Entry>()
    private val usageByOrigin = HashMap<String, ArrayDeque<Usage>>()
    private val floorsByOrigin = HashMap<String, Long>()
    private var totalBytes = 0L

    fun offer(envelope: RelayEnvelope): RelayAdmission = synchronized(lock) {
        val now = clockSec()
        if (envelope.clampedExpiryUnixSec(now) <= now) return RelayAdmission.RejectedExpired
        val hashKey = envelope.envelopeHash().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        if (entriesByHash.containsKey(hashKey)) return RelayAdmission.RejectedDuplicate

        val originKey = envelope.originDeviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val window = usageByOrigin.getOrPut(originKey) { ArrayDeque() }
        pruneWindow(window, now - 3_600L)
        val hourBytes = window.sumOf { it.sizeBytes }
        val sizeBytes = envelope.encode().size.toLong()
        val minuteCount = window.count { it.atSec > now - 60L }
        if (hourBytes + sizeBytes > perOriginBytesPerHour || minuteCount >= burstEnvelopesPerMinute) {
            return RelayAdmission.RejectedRateLimited
        }
        if (sizeBytes > maxCacheBytes) return RelayAdmission.RejectedQuota

        evictUntilFits(sizeBytes)
        entriesByHash[hashKey] = Entry(envelope, sizeBytes, now)
        totalBytes += sizeBytes
        window.addLast(Usage(now, sizeBytes))
        RelayAdmission.Accepted
    }

    /** Removes and returns all cached envelopes for [originDeviceId] in origin-sequence order. */
    fun drainFor(originDeviceId: ByteArray): List<RelayEnvelope> = synchronized(lock) {
        val originHex = originDeviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val mine = entriesByHash.values
            .filter { it.envelope.originDeviceId.contentEquals(originDeviceId) }
            .sortedBy { it.envelope.originSeq }
        for (entry in mine) {
            val key = entry.envelope.envelopeHash().joinToString("") { "%02x".format(it.toInt() and 0xff) }
            entriesByHash.remove(key)
            totalBytes -= entry.sizeBytes
        }
        if (mine.isNotEmpty()) {
            val floor = floorsByOrigin[originHex] ?: 1L
            floorsByOrigin[originHex] = RelayCachePolicy.advanceFloorAfterEviction(
                floor,
                mine.map { it.envelope.originSeq }.toSet(),
            )
        }
        mine.map { it.envelope }
    }

    /** Next expected origin sequence (contiguous floor after evictions/drains). */
    fun floorFor(originDeviceId: ByteArray): Long = synchronized(lock) {
        val key = originDeviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        floorsByOrigin[key] ?: 1L
    }

    fun totalBytes(): Long = synchronized(lock) { totalBytes }

    fun entryCount(): Int = synchronized(lock) { entriesByHash.size }

    private fun pruneWindow(window: ArrayDeque<Usage>, cutoffSec: Long) {
        while (true) {
            val first = window.peekFirst() ?: break
            if (first.atSec > cutoffSec) break
            window.pollFirst()
        }
    }

    private fun evictUntilFits(incomingBytes: Long) {
        if (totalBytes + incomingBytes <= maxCacheBytes) return
        val evictedByOrigin = HashMap<String, MutableSet<Long>>()
        val oldestFirst = entriesByHash.entries.sortedWith(
            compareBy<Map.Entry<String, Entry>> { it.value.storedAtSec }.thenBy { it.key },
        )
        for ((key, entry) in oldestFirst) {
            if (totalBytes + incomingBytes <= maxCacheBytes) break
            entriesByHash.remove(key)
            totalBytes -= entry.sizeBytes
            val originKey = entry.envelope.originDeviceId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
            evictedByOrigin.getOrPut(originKey) { mutableSetOf() } += entry.envelope.originSeq
        }
        for ((originKey, seqs) in evictedByOrigin) {
            val current = floorsByOrigin[originKey] ?: 1L
            floorsByOrigin[originKey] = RelayCachePolicy.advanceFloorAfterEviction(current, seqs)
        }
    }

    companion object {
        const val DEFAULT_PER_ORIGIN_BYTES_PER_HOUR = 20L * 1024 * 1024
        const val DEFAULT_BURST_PER_MINUTE = 500
    }
}
