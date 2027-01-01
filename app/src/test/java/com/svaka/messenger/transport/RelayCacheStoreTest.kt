package com.svaka.messenger.transport

import com.svaka.messenger.crypto.Ed25519Transport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayCacheStoreTest {
    private val origin = Ed25519Transport.generate()
    private val originId = ByteArray(32) { 0x11 }
    private val nowSec = 1_700_000_000L

    private fun envelope(seq: Long, ciphertext: ByteArray = byteArrayOf(1, 2, 3), expiry: Long = nowSec + 3600): RelayEnvelope =
        RelayEnvelope.createSigned(
            groupTag = ByteArray(16) { 0x22 },
            originDeviceId = originId,
            originSeq = seq,
            expiryUnixSec = expiry,
            mlsCiphertextBytes = ciphertext,
            transportPrivateSeed32 = origin.privateSeed,
        )

    @Test
    fun accepts_drains_in_sequence_order_and_advances_floor() {
        val store = RelayCacheStore(clockSec = { nowSec })
        assertEquals(RelayAdmission.Accepted, store.offer(envelope(2)))
        assertEquals(RelayAdmission.Accepted, store.offer(envelope(1)))
        assertEquals(RelayAdmission.RejectedDuplicate, store.offer(envelope(1)))
        assertEquals(1L, store.floorFor(originId))
        val drained = store.drainFor(originId)
        assertEquals(listOf(1L, 2L), drained.map { it.originSeq })
        assertEquals(3L, store.floorFor(originId))
        assertEquals(0, store.entryCount())
    }

    @Test
    fun expired_and_rate_limited_envelopes_are_rejected() {
        val store = RelayCacheStore(
            clockSec = { nowSec },
            perOriginBytesPerHour = 2_000,
            burstEnvelopesPerMinute = 2,
        )
        assertEquals(RelayAdmission.RejectedExpired, store.offer(envelope(1, expiry = nowSec - 10)))
        assertEquals(RelayAdmission.Accepted, store.offer(envelope(1)))
        assertEquals(RelayAdmission.Accepted, store.offer(envelope(2)))
        // Burst cap reached (2/min) before byte cap.
        assertEquals(RelayAdmission.RejectedRateLimited, store.offer(envelope(3)))
    }

    @Test
    fun quota_eviction_is_oldest_first_and_floor_stops_at_gap() {
        var clock = nowSec
        val store = RelayCacheStore(
            clockSec = { clock },
            maxCacheBytes = 10_000,
            perOriginBytesPerHour = Long.MAX_VALUE / 4,
            burstEnvelopesPerMinute = 100_000,
        )
        val filler = ByteArray(4_000) { 0x5a }
        assertEquals(RelayAdmission.Accepted, store.offer(envelope(1, filler)))
        clock += 1
        assertEquals(RelayAdmission.Accepted, store.offer(envelope(3, filler))) // gap at seq 2
        clock += 1
        assertEquals(RelayAdmission.Accepted, store.offer(envelope(4, filler)))
        // Third ~3.2KB envelope pushes total over 10KB once 4th arrives; oldest (seq1) evicted,
        // floor advances 1 -> 2 and stops at the missing seq 2.
        assertTrue(store.totalBytes() <= 10_000)
        assertEquals(2L, store.floorFor(originId))
        val remaining = store.drainFor(originId).map { it.originSeq }
        assertEquals(listOf(3L, 4L), remaining)
    }
}
