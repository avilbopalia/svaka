package com.svaka.messenger.messaging

import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class WireEnvelopeAndOutboxTest {
    private fun env(kind: AppEnvelopeKind = AppEnvelopeKind.TEXT, body: ByteArray = "hello".toByteArray(), expiry: Long? = null, msgByte: Int = 1) =
        AppEnvelope(
            msgId = ByteArray(16) { (it + msgByte).toByte() },
            conversationId = ByteArray(16) { 3 },
            senderDeviceId = ByteArray(32) { 4 },
            senderMemberId = ByteArray(16) { 5 },
            lamportClock = 7,
            replyToMsgId = null,
            expiresAtUnixMs = expiry,
            kind = kind,
            bodyBytes = body,
        )

    @Test
    fun app_envelope_all_kinds_roundtrip_canonical_and_size_guards() {
        for (kind in AppEnvelopeKind.entries) {
            val e = env(kind, body = byteArrayOf(0, 1, 0, 2))
            val decoded = AppEnvelope.decode(e.encode())
            assertEquals(kind, decoded.kind)
            assertArrayEquals(e.bodyBytes, decoded.bodyBytes)
            assertArrayEquals(e.encode(), decoded.encode())
        }
        val text = env(AppEnvelopeKind.TEXT, "héllo".toByteArray()).let { AppEnvelope.decode(it.encode()) }
        assertEquals("héllo", text.textBody())

        // Text char cap: 16,001 ASCII chars exceeds 16,000 char logical cap (under 64KB byte cap).
        try {
            env(AppEnvelopeKind.TEXT, ByteArray(16_001) { 'a'.code.toByte() })
            fail("overlong text accepted")
        } catch (_: IllegalArgumentException) {
        }
        // Invalid UTF-8 rejected.
        try {
            env(AppEnvelopeKind.TEXT, byteArrayOf(0xc0.toByte(), 0x80.toByte()))
            fail("overlong UTF-8 accepted")
        } catch (_: IllegalArgumentException) {
        }
        // Body over kind cap rejected.
        try {
            env(AppEnvelopeKind.FILE_KEY, ByteArray(5000))
            fail("oversize FILE_KEY accepted")
        } catch (_: IllegalArgumentException) {
        }
        // Trailing bytes rejected (non-canonical).
        try {
            AppEnvelope.decode(env().encode() + 0)
            fail("trailing byte accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.WIRE_MALFORMED, e.error)
        }
    }

    @Test
    fun lamport_receipt_routing_and_ratchet_safety_rule() {
        assertEquals(6L, LamportClock.next(5, 2))
        assertEquals(11L, LamportClock.next(3, 10))

        val receipt = ReceiptBody(ByteArray(16) { 1 }, ByteArray(16) { 2 }, ByteArray(32) { 3 }, ReceiptType.READ, 999)
        val decoded = ReceiptBody.decode(receipt.encode())
        assertEquals(ReceiptType.READ, decoded.receiptType)

        // Receipt about Family message routes inside DIRECT(S,M), never Family conversation.
        val directId = ByteArray(16) { 9 }
        val target = ReceiptRouting.targetConversationId(true, ByteArray(16) { 8 }, directId)
        assertTrue(target.contentEquals(directId))
        // 1:1 receipt stays in 1:1 conversation.
        val oneOnOne = ByteArray(16) { 8 }
        assertTrue(ReceiptRouting.targetConversationId(false, oneOnOne, directId).contentEquals(oneOnOne))
        // Missing direct group refuses rather than leaking to Family.
        try {
            ReceiptRouting.targetConversationId(true, oneOnOne, null)
            fail("receipt leaked to family group")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.MLS_POLICY_REJECTED, e.error)
        }

        assertTrue(ReceiptRouting.shouldApply(true, true, ReceiptType.READ, true))
        assertFalse(ReceiptRouting.shouldApply(true, true, ReceiptType.READ, false))
        assertFalse(ReceiptRouting.shouldApply(true, false, ReceiptType.DELIVERED, true))
        assertFalse(ReceiptRouting.shouldApply(false, true, ReceiptType.DELIVERED, true))

        // Expired message: ratchet state + ciphertext hash committed, visible insert skipped.
        val expired = DecryptedMessageGate.decide(env(expiry = 1000), nowUnixMs = 1000, alreadyInMessagesTable = false)
        assertTrue(expired.commitMlsRatchetState)
        assertTrue(expired.recordCiphertextHash)
        assertFalse(expired.insertVisibleMessage)
        // Duplicate msgId: same rule.
        val dup = DecryptedMessageGate.decide(env(), nowUnixMs = 500, alreadyInMessagesTable = true)
        assertTrue(dup.commitMlsRatchetState)
        assertFalse(dup.insertVisibleMessage)
        // Fresh message inserted normally.
        assertTrue(DecryptedMessageGate.decide(env(), 500, false).insertVisibleMessage)
    }

    @Test
    fun outbox_state_machine_is_monotonic_and_honors_settings() {
        val sm = OutboxStateMachine
        assertEquals(DeliveryState.QUEUED_LOCAL, sm.reduce(DeliveryState.DRAFT_LOCAL, OutboxEvent.Send).state)
        assertEquals(DeliveryState.CACHED_RELAY, sm.reduce(DeliveryState.QUEUED_LOCAL, OutboxEvent.RelayCachedConfirmed).state)
        // Own-device ack (countsTowardDelivery=false) does not mark DELIVERED.
        assertEquals(
            DeliveryState.CACHED_RELAY,
            sm.reduce(DeliveryState.CACHED_RELAY, OutboxEvent.DeliveryAckVerified(countsTowardDelivery = false)).state,
        )
        val delivered = sm.reduce(DeliveryState.CACHED_RELAY, OutboxEvent.DeliveryAckVerified()).state
        assertEquals(DeliveryState.DELIVERED, delivered)
        // Late relay ack never regresses DELIVERED -> CACHED_RELAY.
        assertEquals(delivered, sm.reduce(delivered, OutboxEvent.RelayCachedConfirmed).state)
        // Read receipts disabled -> never SEEN.
        assertEquals(delivered, sm.reduce(delivered, OutboxEvent.ReadAckVerified(readReceiptsEnabled = false)).state)
        assertEquals(DeliveryState.SEEN, sm.reduce(delivered, OutboxEvent.ReadAckVerified(readReceiptsEnabled = true)).state)
        // Cancel only from QUEUED_LOCAL.
        assertEquals(DeliveryState.CANCELLED_LOCAL, sm.reduce(DeliveryState.QUEUED_LOCAL, OutboxEvent.CancelPending).state)
        assertEquals(DeliveryState.CACHED_RELAY, sm.reduce(DeliveryState.CACHED_RELAY, OutboxEvent.CancelPending).state)
        // Hard expiry of outbox item -> EXPIRED_UNDELIVERED and explicit user retry path.
        assertEquals(DeliveryState.EXPIRED_UNDELIVERED, sm.reduce(DeliveryState.QUEUED_LOCAL, OutboxEvent.HardExpiryReached).state)
        assertTrue(sm.isOutboxHardExpired(0, 14L * 86400 * 1000, 14))
        assertFalse(sm.isOutboxHardExpired(0, 13L * 86400 * 1000, 14))
        assertTrue(OutboxStateMachine.RetryBackoff.nextDelayMs(1, 123L) >= 4_000L)
        for (attempt in 1..20) {
            val d = OutboxStateMachine.RetryBackoff.nextDelayMs(attempt, attempt * 12345L)
            assertTrue("backoff in bounds: $d", d in 1_000L..OutboxStateMachine.RetryBackoff.CAP_MS)
        }
    }
}
