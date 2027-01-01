package com.svaka.messenger.roster

import com.svaka.messenger.data.db.AvailableKeyPackageEntity
import com.svaka.messenger.data.db.IssuedKeyPackageLogEntity
import com.svaka.messenger.data.db.KeyPackageDao

/**
 * Single-use KeyPackage pool policy and transactional pop helpers (Algorithm D, §12.5).
 * Pool sizes are 30..50 ordinary single-use KeyPackages plus one last-resort package.
 */
object KeyPackagePoolPolicy {
    const val MIN_TARGET_BATCH = 30
    const val MAX_TARGET_BATCH = 50
    const val DEFAULT_TARGET_BATCH = 40
    const val REPLENISH_THRESHOLD = 10

    /** Non-last-resort pool entries expire after 30 days. */
    const val DEFAULT_EXPIRY_SEC = 30L * 24 * 3600

    /** Last-resort entries are shorter lived (7 days) and rotated after any use. */
    const val LAST_RESORT_EXPIRY_SEC = 7L * 24 * 3600

    const val LAST_RESORT_WINDOW_MS = 3_600_000L
    const val LAST_RESORT_MAX_PER_REQUESTER = 5

    fun validateBatchSize(size: Int) {
        require(size in MIN_TARGET_BATCH..MAX_TARGET_BATCH) { "KeyPackage batch size must be 30..50" }
    }

    fun targetBatch(targetDeviceIdActive: Boolean, configuredSize: Int = DEFAULT_TARGET_BATCH): Int {
        validateBatchSize(configuredSize)
        return if (targetDeviceIdActive) configuredSize else 0
    }

    fun needsReplenish(availableCount: Int, targetDeviceIdActive: Boolean): Boolean =
        targetDeviceIdActive && availableCount < REPLENISH_THRESHOLD

    fun replenishCount(availableCount: Int, target: Int = DEFAULT_TARGET_BATCH): Int {
        validateBatchSize(target)
        require(availableCount >= 0)
        if (availableCount >= REPLENISH_THRESHOLD) return 0
        return (target - availableCount).coerceAtLeast(0)
    }

    fun ordinaryExpirySec(nowSec: Long): Long = nowSec + DEFAULT_EXPIRY_SEC

    fun lastResortExpirySec(nowSec: Long): Long = nowSec + LAST_RESORT_EXPIRY_SEC

    /** Rate limiter for last-resort KeyPackage handout per requesting device (monotonic clock). */
    class LastResortRateLimiter(
        private val maxPerWindow: Int = LAST_RESORT_MAX_PER_REQUESTER,
        private val windowMs: Long = LAST_RESORT_WINDOW_MS,
        private val monotonicMs: () -> Long = { System.nanoTime() / 1_000_000L },
    ) {
        private val timestamps = HashMap<String, ArrayDeque<Long>>()
        private var lastPoolRotationMs: Long = 0L

        init {
            require(maxPerWindow >= 1 && windowMs > 0)
            lastPoolRotationMs = monotonicMs()
        }

        @Synchronized
        fun tryAcquire(requesterDeviceId: ByteArray): Boolean {
            require(requesterDeviceId.size == 32) { "requesterDeviceId must be 32 bytes" }
            val key = hexKey(requesterDeviceId)
            val now = monotonicMs()
            val q = timestamps.getOrPut(key) { ArrayDeque() }
            while (q.isNotEmpty() && now - q.first() >= windowMs) q.removeFirst()
            if (q.size >= maxPerWindow) return false
            q.addLast(now)
            return true
        }

        /** Pool rotation trigger: rotate last-resort after use and whenever window turns over. */
        @Synchronized
        fun shouldRotate(nowMs: Long = monotonicMs(), lastResortConsumed: Boolean = false): Boolean =
            lastResortConsumed || nowMs - lastPoolRotationMs >= windowMs

        @Synchronized
        fun recordRotated(nowMs: Long = monotonicMs()) {
            lastPoolRotationMs = nowMs
        }
    }
}

/** Synchronous transaction boundary abstraction so pop + log run in one SQLite transaction. */
interface TransactionRunner {
    fun <R> run(block: () -> R): R
}

class KeyPackagePoolAllocator(
    private val dao: KeyPackageDao,
    private val txRunner: TransactionRunner,
) {
    /** Deletes expired pool rows for target and atomically pops the oldest available row. */
    fun popOneAvailableKeyPackageSync(targetDeviceId: ByteArray, nowSec: Long): AvailableKeyPackageEntity? =
        popAndRunSync(targetDeviceId, nowSec) { it }

    /**
     * Atomically pops (if present), logs `issued_key_package_log`, and runs [block] (staged MLS add +
     * policy check + commit metadata writes). Any exception thrown by [block] must propagate out of
     * `txRunner.run` so SQLite rolls back the pool pop, and the caller then calls `abortStaged`.
     */
    fun <T> popAndRunSync(
        targetDeviceId: ByteArray,
        nowSec: Long,
        block: (AvailableKeyPackageEntity?) -> T,
    ): T = txRunner.run {
        dao.deleteExpiredForTargetSync(targetDeviceId, nowSec)
        val row = dao.findOldestAvailableSync(targetDeviceId, nowSec)
        if (row != null) {
            val deleted = dao.deleteByHashSync(row.keyPackageHash)
            if (deleted != 1) throw IllegalStateException("guarded key package delete failed; abort pop")
            val inserted = dao.logIssued(
                IssuedKeyPackageLogEntity(row.keyPackageHash, null, System.currentTimeMillis()),
            )
            if (inserted == -1L) throw IllegalStateException("issued_key_package_log insert conflict; abort pop")
        }
        block(row)
    }
}
