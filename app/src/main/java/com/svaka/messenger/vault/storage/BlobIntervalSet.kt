package com.svaka.messenger.vault.storage

/**
 * Pure sorted disjoint non-adjacent interval set for `[start, end)` byte ranges (Algorithm G).
 * Canonical representation invariant: `start < end`, strictly ascending non-overlapping,
 * non-adjacent intervals (`prev.end < next.start`).
 */
object BlobIntervalSet {
    fun normalize(raw: List<Pair<Long, Long>>): List<Pair<Long, Long>> {
        for ((s, e) in raw) require(s >= 0 && e >= s) { "invalid interval [$s, $e)" }
        val sorted = raw.sortedWith(compareBy({ it.first }, { it.second }))
        val out = ArrayList<Pair<Long, Long>>()
        for ((s, e) in sorted) {
            if (e == s) continue // drop zero-length ranges from canonical set
            val last = out.lastOrNull()
            if (last != null && s <= last.second) {
                out[out.lastIndex] = last.first to maxOf(last.second, e)
            } else {
                out.add(s to e)
            }
        }
        return out
    }

    fun merge(a: List<Pair<Long, Long>>, b: List<Pair<Long, Long>>): List<Pair<Long, Long>> =
        normalize(a + b)

    /** Merge is idempotent on canonical output. */
    fun isCanonical(intervals: List<Pair<Long, Long>>): Boolean {
        if (intervals.any { (s, e) -> s >= e }) return false
        return intervals.zipWithNext().all { (p, n) -> p.second < n.first }
    }

    fun isComplete(intervals: List<Pair<Long, Long>>, expectedCipherSize: Long): Boolean {
        if (expectedCipherSize < 0) return false
        val n = normalize(intervals)
        return n.size == 1 && n[0].first == 0L && n[0].second == expectedCipherSize
    }
}
