package com.svaka.messenger.security.attestation

import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.array
import com.svaka.messenger.wire.asMap
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.requireFields
import com.svaka.messenger.wire.uint
import com.svaka.messenger.wire.uintIn
import java.math.BigInteger
import java.security.cert.X509Certificate

/**
 * Offline-first CRL cache implementing [CrlStatusProvider] for hardware attestation verification.
 *
 * Per-leaf status lookup:
 * - Serial listed as REVOKED in cached snapshot -> [CrlStatus.REVOKED].
 * - Serial explicitly marked GOOD in fresh snapshot -> [CrlStatus.GOOD].
 * - Snapshot missing -> [CrlStatus.UNAVAILABLE] (honest offline signal, never fake GOOD).
 * - Snapshot older than [staleThresholdMs] or past its `nextUpdate` -> [CrlStatus.STALE].
 *
 * Snapshots serialize to canonical CBOR so they can be persisted encrypted inside SQLCipher/Keystore
 * file storage between launches.
 */
class CrlCache(
    val staleThresholdMs: Long = DEFAULT_STALE_THRESHOLD_MS,
) : CrlStatusProvider {
    private val lock = Any()
    private val statusesBySerial = HashMap<String, EntryStatus>()
    private var snapshotCachedAtMs: Long? = null
    private var nextUpdateMs: Long? = null

    private enum class EntryStatus(val wire: Int) {
        GOOD(1),
        REVOKED(2),
    }

    fun recordSnapshot(
        entries: Map<BigInteger, Boolean>,
        cachedAtMs: Long,
        nextUpdateMs: Long? = null,
    ) {
        require(cachedAtMs >= 0) { "cachedAtMs must be >= 0" }
        val encodedEntries = entries.map { (serial, revoked) ->
            require(serial.signum() > 0) { "certificate serial must be positive" }
            val bytes = unsignedBytes(serial)
            hexOf(bytes) to Pair(bytes, if (revoked) EntryStatus.REVOKED.wire else EntryStatus.GOOD.wire)
        }.toMap()
        replaceSnapshot(cachedAtMs, nextUpdateMs, encodedEntries)
    }

    private fun replaceSnapshot(cachedAtMs: Long, nextUpdateMs: Long?, map: Map<String, Pair<ByteArray, Int>>) {
        synchronized(lock) {
            statusesBySerial.clear()
            for ((key, value) in map) statusesBySerial[key] = EntryStatus.entries.first { it.wire == value.second }
            snapshotCachedAtMs = cachedAtMs
            this.nextUpdateMs = nextUpdateMs
            serialBytesByKey.clear()
            for ((k, v) in map) serialBytesByKey[k] = v.first
        }
    }

    private val serialBytesByKey = HashMap<String, ByteArray>()

    fun snapshotAgeMs(nowMs: Long): Long? = synchronized(lock) {
        snapshotCachedAtMs?.let { maxOf(0L, nowMs - it) }
    }

    fun nextRefreshDueMs(): Long? = synchronized(lock) { nextUpdateMs }

    override fun status(leaf: X509Certificate, nowMs: Long): CrlReport {
        val serial = leaf.serialNumber
        return statusForSerial(serial, nowMs)
    }

    fun statusForSerial(serial: BigInteger, nowMs: Long): CrlReport = synchronized(lock) {
        val cachedAt = snapshotCachedAtMs ?: return CrlReport(CrlStatus.UNAVAILABLE, null)
        val key = hexOf(unsignedBytes(serial))
        val entryStatus = statusesBySerial[key]
        if (entryStatus == EntryStatus.REVOKED) {
            // Revocation stays reported as revoked even if the cached snapshot is old.
            return CrlReport(CrlStatus.REVOKED, cachedAt)
        }
        val nextUpd = nextUpdateMs
        val stale = nowMs - cachedAt > staleThresholdMs || (nextUpd != null && nowMs > nextUpd)
        return if (stale) CrlReport(CrlStatus.STALE, cachedAt) else CrlReport(CrlStatus.GOOD, cachedAt)
    }

    fun encodeSnapshot(): ByteArray = synchronized(lock) {
        val entriesList = serialBytesByKey.values.map { serialBytes ->
            val k = hexOf(serialBytes)
            val st = statusesBySerial[k] ?: EntryStatus.GOOD
            CborMapBuilder().put(1, serialBytes).put(2, st.wire).build()
        }
        // Deterministic order by serial bytes.
        val sortedItems = entriesList.sortedWith { a, b ->
            val ab = (a.get(1UL) as CborValue.Bytes).value
            val bb = (b.get(1UL) as CborValue.Bytes).value
            compareUnsigned(ab, bb)
        }
        CanonicalCbor.encode(
            CborMapBuilder()
                .put(1, snapshotCachedAtMs ?: 0L)
                .put(2, nextUpdateMs?.let { CborValue.UInt(it.toULong()) } ?: CborValue.Null)
                .put(3, CborValue.Arr(sortedItems))
                .build(),
        )
    }

    fun restoreSnapshot(encoded: ByteArray) {
        if (encoded.size > MAX_SNAPSHOT_BYTES) throw IllegalArgumentException("CRL snapshot too large")
        val map = CanonicalCbor.decodeCanonical(encoded).asMap()
        map.requireFields(FIELDS)
        val cachedAtRaw = map.uint(1)
        val nextRaw = map.get(2UL)
        val nextMs: Long? = when (nextRaw) {
            null, CborValue.Null -> null
            is CborValue.UInt -> nextRaw.value.toLong()
            else -> throw IllegalArgumentException("nextUpdate must be uint or null")
        }
        val cachedAt = if (cachedAtRaw == 0UL) null else cachedAtRaw.toLong()
        val entries = map.array(3)
        require(entries.size <= MAX_ENTRIES) { "too many CRL entries" }
        val out = HashMap<String, Pair<ByteArray, Int>>()
        for (item in entries) {
            val m = item.asMap()
            m.requireFields(setOf(1, 2))
            val serialBytes = m.bytes(1)
            require(serialBytes.isNotEmpty() && serialBytes.size <= 32) { "bad serial length" }
            val st = when (m.uintIn(2, 1u, 2u).toInt()) {
                1 -> EntryStatus.GOOD.wire
                else -> EntryStatus.REVOKED.wire
            }
            out[hexOf(serialBytes)] = Pair(serialBytes, st)
        }
        synchronized(lock) {
            statusesBySerial.clear()
            serialBytesByKey.clear()
            for ((k, v) in out) {
                statusesBySerial[k] = if (v.second == 1) EntryStatus.GOOD else EntryStatus.REVOKED
                serialBytesByKey[k] = v.first
            }
            snapshotCachedAtMs = cachedAt
            this.nextUpdateMs = nextMs
        }
    }

    companion object {
        const val DEFAULT_STALE_THRESHOLD_MS = 7L * 24 * 3_600_000L
        const val DEFAULT_REFRESH_INTERVAL_MS = 24L * 3_600_000L
        private const val MAX_ENTRIES = 65_536
        private const val MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
        private val FIELDS = setOf(1, 2, 3)

        fun unsignedBytes(value: BigInteger): ByteArray {
            val b = value.toByteArray()
            return if (b.size > 1 && b[0] == 0.toByte()) b.copyOfRange(1, b.size) else b
        }

        private fun hexOf(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

        private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
            val n = minOf(a.size, b.size)
            for (i in 0 until n) {
                val x = a[i].toInt() and 0xff
                val y = b[i].toInt() and 0xff
                if (x != y) return x.compareTo(y)
            }
            return a.size.compareTo(b.size)
        }

        /** Pure refresh decision: refresh when never fetched or age exceeds interval. */
        fun shouldRefresh(cache: CrlCache, nowMs: Long, refreshIntervalMs: Long = DEFAULT_REFRESH_INTERVAL_MS): Boolean {
            val age = cache.snapshotAgeMs(nowMs) ?: return true
            return age >= refreshIntervalMs
        }
    }
}
