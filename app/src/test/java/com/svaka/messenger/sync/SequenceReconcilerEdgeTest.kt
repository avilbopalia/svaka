package com.svaka.messenger.sync

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SequenceReconcilerEdgeTest {
    @Test
    fun sequence_vector_bit_boundaries_and_empty_build() {
        val empty = SequenceVector.build(1, emptySet())
        assertEquals(0L, empty.highestContiguousSeq)
        assertFalse(empty.peerHas(1))

        // Sparse set with gap at 2 -> highestContiguous = 1; last window bit index 4095 = seq 4096.
        val sparse = SequenceVector.build(1, setOf(1L, 3L, 4096L))
        assertEquals(1L, sparse.highestContiguousSeq)
        assertTrue(sparse.peerHas(3))
        assertTrue(sparse.peerHas(4096))
        assertFalse(sparse.peerHas(4097))

        val allWindow = (1L..5000L).toSet()
        val full = SequenceVector.build(1, allWindow)
        assertEquals(5000L, full.highestContiguousSeq)
        assertTrue(full.peerHas(5000))
        assertFalse(full.peerHas(5000 + 4097))
    }

    @Test
    fun compute_want_ranges_gap_flush_and_floor_clipping() {
        // Peer has 1..20 contiguous, 25, 30 present above contiguous? Build bitmap entries explicitly.
        val vec = SequenceVector.build(1, setOf(1L, 2L, 3L, 4L, 5L, 6L, 7L, 8L, 9L, 10L, 20L))
        assertEquals(10L, vec.highestContiguousSeq)
        assertTrue(vec.peerHas(20))
        assertFalse(vec.peerHas(15))

        // Requester already has {2, 4} -> wanted intervals from peer contiguous [1..10] split around {2,4} -> [1],[3],[5..10] + [20].
        val wants = SequenceReconciler.computeWantRanges(vec, 1, requesterAlreadyHas = { it == 2L || it == 4L })
        assertEquals(listOf(1L..1L, 3L..3L, 5L..10L, 20L..20L), wants)

        // Requester floor 25 -> wants only sequences >=25 that peer has (20 excluded, 25 not in peer -> empty).
        val floor25 = SequenceReconciler.computeWantRanges(vec, 25, requesterAlreadyHas = { false })
        assertEquals(emptyList<LongRange>(), floor25)

        // Below availableFromSeq peer does not have.
        assertFalse(SequenceVector(10, 12, ByteArray(512)).peerHas(9))
        assertEquals(0, SequenceReconciler.buildPage(emptyList(), startSeq = 1).size)
    }

    @Test
    fun sequence_vector_and_reconciler_reject_invalid_arguments() {
        assertThrows(IllegalArgumentException::class.java) { SequenceVector(0, 0, ByteArray(512)) }
        assertThrows(IllegalArgumentException::class.java) { SequenceVector(1, 0, ByteArray(511)) }
        assertThrows(IllegalArgumentException::class.java) { SequenceVector.build(0, emptySet()) }
        assertThrows(ProtocolException::class.java) { SequenceVector.decode(ByteArray(16 + 512 - 1)) }
        assertThrows(ProtocolException::class.java) { SequenceVector.decode(ByteArray(16 + 512 + 1)) }

        val vec = SequenceVector.build(1, setOf(1L, 2L))
        assertThrows(IllegalArgumentException::class.java) {
            SequenceReconciler.computeWantRanges(vec, requesterFloor = 0, requesterAlreadyHas = { false })
        }
        assertThrows(IllegalArgumentException::class.java) {
            SequenceReconciler.computeWantRanges(vec, requesterFloor = 1, requesterAlreadyHas = { false }, maxRanges = 0)
        }
        assertThrows(IllegalArgumentException::class.java) { SequenceReconciler.buildPage(emptyList(), startSeq = 0) }
        assertThrows(IllegalArgumentException::class.java) { SequenceReconciler.buildPage(emptyList(), startSeq = 1, maxCount = 0) }
        assertThrows(IllegalArgumentException::class.java) { SequenceReconciler.buildPage(emptyList(), startSeq = 1, maxCount = 129) }

        val oversize = assertThrows(ProtocolException::class.java) {
            SequenceReconciler.buildPage(listOf(ByteArray(SequenceReconciler.MAX_PAGE_BYTES)), startSeq = 1)
        }
        assertEquals(ErrorCode.FRAME_TOO_LARGE, oversize.error)
    }
}
