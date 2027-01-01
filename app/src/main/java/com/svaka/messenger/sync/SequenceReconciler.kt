package com.svaka.messenger.sync

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException

/**
 * Sequence reconciliation between peers (Algorithm E).
 *
 * `SequenceVector` per `(groupTag, originDeviceId)` advertises:
 * - `availableFromSeq` = `origin_seq_floors.first_available_seq` (below this peer has evicted)
 * - `highestContiguousSeq` = highest sequence in the contiguous chain starting at `availableFromSeq`
 * - `presentBitmap` (512B = 4,096 bits) over the next 4,096 numbers ABOVE `highestContiguousSeq`:
 *   bit `i` = sequence `highestContiguousSeq + 1 + i`, set when PEER HAS that sequence.
 * Bit `i` lives at byte `i / 8`, bit position `i % 8` (LSB first).
 */
data class SequenceVector(
    val availableFromSeq: Long,
    val highestContiguousSeq: Long,
    val presentBitmap: ByteArray,
) {
    init {
        require(availableFromSeq >= 1) { "availableFromSeq must be >= 1" }
        require(highestContiguousSeq >= availableFromSeq - 1) { "highestContiguousSeq below availableFromSeq - 1" }
        require(presentBitmap.size == BITMAP_BYTES) { "presentBitmap must be $BITMAP_BYTES bytes" }
    }

    fun peerHas(sequence: Long): Boolean = when {
        sequence < availableFromSeq -> false
        sequence <= highestContiguousSeq -> true
        else -> {
            val bitIndex = sequence - highestContiguousSeq - 1
            if (bitIndex < 0 || bitIndex >= WINDOW_SIZE) {
                false
            } else {
                presentBitmap[(bitIndex / 8).toInt()].toInt() and (1 shl (bitIndex % 8).toInt()) != 0
            }
        }
    }

    fun encode(): ByteArray {
        val out = ByteArray(8 + 8 + BITMAP_BYTES)
        writeLongBE(availableFromSeq, out, 0)
        writeLongBE(highestContiguousSeq, out, 8)
        presentBitmap.copyInto(out, 16)
        return out
    }

    companion object {
        const val WINDOW_SIZE = 4096
        const val BITMAP_BYTES = 512

        fun build(availableFromSeq: Long, peerPresentSeqs: Set<Long>): SequenceVector {
            require(availableFromSeq >= 1)
            var contiguous = availableFromSeq - 1
            while (peerPresentSeqs.contains(contiguous + 1) && contiguous < Long.MAX_VALUE - 1) contiguous++
            val bitmap = ByteArray(BITMAP_BYTES)
            for (i in 0 until WINDOW_SIZE) {
                val seq = contiguous + 1 + i
                if (peerPresentSeqs.contains(seq)) {
                    bitmap[i / 8] = (bitmap[i / 8].toInt() or (1 shl (i % 8))).toByte()
                }
            }
            return SequenceVector(availableFromSeq, contiguous, bitmap)
        }

        fun decode(bytes: ByteArray): SequenceVector {
            if (bytes.size != 16 + BITMAP_BYTES) throw ProtocolException(ErrorCode.WIRE_MALFORMED, "bad sequence vector size")
            val from = readLongBE(bytes, 0)
            val high = readLongBE(bytes, 8)
            return try {
                SequenceVector(from, high, bytes.copyOfRange(16, bytes.size))
            } catch (e: IllegalArgumentException) {
                throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid sequence vector", e)
            }
        }

        private fun writeLongBE(value: Long, out: ByteArray, off: Int) {
            for (i in 0 until 8) out[off + i] = ((value ushr (56 - 8 * i)) and 0xff).toByte()
        }

        private fun readLongBE(b: ByteArray, off: Int): Long {
            var v = 0L
            for (i in 0 until 8) v = (v shl 8) or (b[off + i].toLong() and 0xff)
            return v
        }
    }
}

object SequenceReconciler {
    const val MAX_GET_COUNT = 128
    const val MAX_PAGE_BYTES = 2 * 1024 * 1024
    const val MAX_ORIGINS_PER_HELLO = 64
    private const val MAX_WANT_SPAN = 65_536

    /**
     * `wantRanges` = sequences PEER HAS that requester genuinely still needs:
     * - above BOTH `peer.availableFromSeq` and requester's `requesterFloor` (so we never re-pull
     *   sequences we already evicted long ago / marked expired);
     * - not already held/processed by requester (`requesterAlreadyHas`).
     * Bounded scan (`MAX_WANT_SPAN`) and bounded range count (`maxRanges`).
     */
    fun computeWantRanges(
        peer: SequenceVector,
        requesterFloor: Long,
        requesterAlreadyHas: (Long) -> Boolean,
        maxRanges: Int = 64,
    ): List<LongRange> {
        require(requesterFloor >= 1 && maxRanges >= 1)
        val ranges = ArrayList<LongRange>()
        val startScan = maxOf(peer.availableFromSeq, requesterFloor)
        var currentStart: Long? = null
        var lastWanted: Long? = null
        var scanned = 0

        fun flush() {
            val s = currentStart
            val e = lastWanted
            if (s != null && e != null && ranges.size < maxRanges) ranges.add(s..e)
            currentStart = null
            lastWanted = null
        }

        // Contiguous region is O(1) — but intersect with gaps requires bounded walk; cap work.
        var seq = startScan
        val upperBound = minOf(peer.highestContiguousSeq + SequenceVector.WINDOW_SIZE, startScan + MAX_WANT_SPAN)
        while (seq <= upperBound && scanned < MAX_WANT_SPAN && ranges.size < maxRanges) {
            val peerHas = peer.peerHas(seq)
            val want = peerHas && !requesterAlreadyHas(seq)
            if (want) {
                if (currentStart == null) currentStart = seq
                lastWanted = seq
            } else {
                flush()
            }
            if (seq == Long.MAX_VALUE) break
            seq++
            scanned++
        }
        flush()
        return ranges
    }

    fun validateGetPageRequest(startSeq: Long, endSeq: Long, maxCount: Int): List<LongRange> {
        if (startSeq < 1 || endSeq < startSeq || maxCount < 1 || maxCount > MAX_GET_COUNT) {
            throw ProtocolException(ErrorCode.WIRE_MALFORMED, "invalid GetEnvelopes range/count")
        }
        val end = minOf(endSeq, startSeq + maxCount - 1)
        return listOf(startSeq..end)
    }

    /** Bounded page of encoded outer envelopes within the 2 MB serialized byte page cap. */
    fun buildPage(frames: List<ByteArray>, startSeq: Long, maxCount: Int = MAX_GET_COUNT): List<ByteArray> {
        require(startSeq >= 1 && maxCount in 1..MAX_GET_COUNT)
        val page = ArrayList<ByteArray>()
        var total = 0L
        if (frames.isNotEmpty() && frames.first().size + 4L > MAX_PAGE_BYTES) {
            // Never return an empty page for available data (would stall peer sync silently).
            throw ProtocolException(ErrorCode.FRAME_TOO_LARGE, "single envelope exceeds 2 MB page budget")
        }
        for (f in frames.take(maxCount)) {
            if (total + f.size + 4 > MAX_PAGE_BYTES) break
            page.add(f)
            total += f.size + 4L
        }
        return page
    }
}
