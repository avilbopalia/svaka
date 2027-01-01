package com.svaka.messenger.push

import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.roster.ErrorCode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PushTicketTest {
    @Test
    fun ticket_encode_decode_roundtrip_and_rejections() {
        val seed = ByteArray(32) { (it + 1).toByte() }
        val pub = Ed25519Transport.publicFromSeed(seed)
        val t = PushTicketCodec.createSigned(
            ticketId = ByteArray(16) { 3 },
            kind = PushTicket.Kind.CALL_INVITE,
            originDeviceId = ByteArray(32) { 5 },
            callSessionId = ByteArray(16) { 6 },
            createdAtUnixSec = 1_000_000,
            endpointHints = byteArrayOf(1, 2, 3),
            privateSeed32 = seed,
        )
        val decoded = PushTicket.decode(t.encode())
        assertArrayEquals(t.signature, decoded.signature)
        assertEquals(t.encodedLength, t.encode().size)
        assertTrue(Ed25519Transport.verify(pub, t.signingBytes(), t.signature))
        assertEquals("30", t.kind.ttlHeaderSec)
        assertEquals("high", t.kind.urgencyHeader)

        assertDecodeFails(t.encode() + 0)
        val badKind = t.encode().also { it[17] = 99 }
        assertDecodeFails(badKind)
        val badVer = t.encode().also { it[0] = 2 }
        assertDecodeFails(badVer)
        assertDecodeFails(ByteArray(10))
        assertEquals("120", PushTicket.Kind.CHAT_WAKE.ttlHeaderSec)
        assertEquals("normal", PushTicket.Kind.CHAT_WAKE.urgencyHeader)
        assertEquals("30", PushTicket.Kind.SELF_TEST.ttlHeaderSec)
    }

    private fun assertDecodeFails(bytes: ByteArray) {
        try {
            PushTicket.decode(bytes)
            throw AssertionError("expected decode failure")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun verifier_enforces_signature_freshness_roster_and_replay() {
        val sender = Ed25519Transport.generate()
        val deviceId = ByteArray(32) { 7 }
        val seen = mutableSetOf<List<Byte>>()
        val verifier = PushTicketVerifier(
            isActiveRosterDevice = { id -> id.contentEquals(deviceId) },
            isTicketSeen = { id -> seen.contains(id.toList()) },
            markTicketSeen = { id, _ -> seen.add(id.toList()) },
        )

        fun signed(id: Int, createdAt: Long = 10_000) = PushTicketCodec.createSigned(
            ticketId = ByteArray(16) { (it + id).toByte() },
            kind = PushTicket.Kind.CHAT_WAKE,
            originDeviceId = deviceId,
            callSessionId = null,
            createdAtUnixSec = createdAt,
            endpointHints = ByteArray(0),
            privateSeed32 = sender.privateSeed,
        )

        val t = signed(1)
        assertEquals(PushTicketVerdict.Accepted, verifier.verifyAndConsume(t, 10_100, sender.publicKey))
        assertEquals(
            PushTicketVerdict.Rejected(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED),
            verifier.verifyAndConsume(t, 10_110, sender.publicKey),
        )
        assertEquals(
            PushTicketVerdict.Rejected(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED),
            verifier.verifyAndConsume(signed(2), 10_181, sender.publicKey),
        )
        assertEquals(
            PushTicketVerdict.Rejected(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED),
            verifier.verifyAndConsume(signed(2), 9_969, sender.publicKey),
        )
        val t3 = signed(3)
        val tamperedSig = t3.signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val tampered = PushTicket(t3.ticketId, t3.kind, t3.originDeviceId, null, t3.createdAtUnixSec, t3.endpointHints, tamperedSig)
        assertEquals(PushTicketVerdict.Rejected(ErrorCode.WIRE_MALFORMED), verifier.verifyAndConsume(tampered, 10_050, sender.publicKey))
        assertEquals(PushTicketVerdict.Accepted, verifier.verifyAndConsume(t3, 10_050, sender.publicKey))

        val otherVerifier = PushTicketVerifier({ false }, { false }, { _, _ -> })
        assertEquals(PushTicketVerdict.Rejected(ErrorCode.WIRE_MALFORMED), otherVerifier.verifyAndConsume(signed(4), 10_050, sender.publicKey))

        val callTicket = PushTicketCodec.createSigned(
            ByteArray(16) { 9 }, PushTicket.Kind.CALL_INVITE, deviceId, ByteArray(16) { 1 }, 10_000, ByteArray(0), sender.privateSeed,
        )
        assertEquals(
            PushTicketVerdict.Rejected(ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED),
            verifier.verifyAndConsume(callTicket, 10_046, sender.publicKey),
        )
        assertEquals("aes128gcm", PushHttpHeaders.forKind(PushTicket.Kind.CHAT_WAKE)["Content-Encoding"])
    }
}
