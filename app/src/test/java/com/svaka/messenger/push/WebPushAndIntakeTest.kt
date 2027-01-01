package com.svaka.messenger.push

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.roster.ErrorCode
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.math.BigInteger
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class WebPushAndIntakeTest {
    private lateinit var db: SvakaDatabase
    private val random = SecureRandom()
    private lateinit var receiverScalar: ByteArray
    private lateinit var receiverPub: ByteArray
    private val auth = ByteArray(16) { (it + 20).toByte() }

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        receiverScalar = newScalar()
        receiverPub = PushCrypto.publicPointFromScalar(receiverScalar)
    }

    @After
    fun tearDown() = db.close()

    private fun newScalar(): ByteArray {
        val n = com.svaka.messenger.crypto.EcdsaP1363.N
        while (true) {
            val c = BigInteger(256, random)
            if (c.signum() > 0 && c < n) {
                val out = ByteArray(32)
                val r = c.toByteArray()
                if (r.size == 32) {
                    r.copyInto(out)
                } else if (r.size == 33 && r[0] == 0.toByte()) {
                    r.copyInto(out, 0, 1, 33)
                } else {
                    r.copyInto(out, 32 - r.size)
                }
                return out
            }
        }
    }

    @Test
    fun okhttp_sender_emits_3158_byte_rfc8291_body_with_exact_headers_and_decrypts_losslessly() {
        val server = MockWebServer()
        server.start()
        try {
            val cap = PushCapability(server.url("/up/topic123").toString(), receiverPub, auth)
            val ticket = ByteArray(124) { (it + 1).toByte() }
            server.enqueue(MockResponse().setResponseCode(201))
            val sender = OkHttpPushSender(allowLoopbackHttpForTests = true)
            val r1 = sender.sendSync(cap, ticket, PushTicket.Kind.CHAT_WAKE)
            assertEquals(PushHttpResult.Accepted(201), r1)
            val req1 = server.takeRequest(3, TimeUnit.SECONDS)!!
            assertEquals("aes128gcm", req1.getHeader("Content-Encoding"))
            assertEquals("application/octet-stream", req1.getHeader("Content-Type"))
            assertEquals("120", req1.getHeader("TTL"))
            assertEquals("normal", req1.getHeader("Urgency"))
            assertEquals(3158, req1.body.size)
            val decrypted = PushCrypto.decrypt(req1.body.readByteArray(), receiverScalar, auth)
            assertArrayEquals(ticket, decrypted)

            server.enqueue(MockResponse().setResponseCode(202))
            sender.sendSync(cap, ticket, PushTicket.Kind.CALL_INVITE)
            val reqCall = server.takeRequest(3, TimeUnit.SECONDS)!!
            assertEquals("30", reqCall.getHeader("TTL"))
            assertEquals("high", reqCall.getHeader("Urgency"))

            // Non-2xx mapping: 410 gone -> EndpointGone; 503 retryable; 400 non-retryable.
            server.enqueue(MockResponse().setResponseCode(410))
            assertEquals(PushHttpResult.EndpointGone(410), sender.sendSync(cap, ticket, PushTicket.Kind.CHAT_WAKE))
            server.enqueue(MockResponse().setResponseCode(503))
            val f503 = sender.sendSync(cap, ticket, PushTicket.Kind.CHAT_WAKE) as PushHttpResult.Failed
            assertEquals(ErrorCode.PUSH_ENDPOINT_HTTP_FAIL, f503.code)
            assertTrue(f503.retryable)
            server.enqueue(MockResponse().setResponseCode(400))
            val f400 = sender.sendSync(cap, ticket, PushTicket.Kind.CHAT_WAKE) as PushHttpResult.Failed
            assertEquals(false, f400.retryable)

            assertEquals(false, OkHttpPushSender.isAllowedEndpoint("http://push.public.example/abc"))
            assertEquals(true, OkHttpPushSender.isAllowedEndpoint("https://ntfy.example.org/up"))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun push_intake_decrypts_verifies_replay_guards_in_sqlcipher_and_dispatches_wakes() {
        val store = InMemoryPushKeyStore()
        store.save("main", PushSubscriptionSecrets(receiverScalar.copyOf(), auth.copyOf(), "https://up.test/abc"))
        val bobTransport = Ed25519Transport.generate()
        val bobDevice = ByteArray(32) { 0x55 }
        var bobActive = true
        val intake = PushIntakeCoordinator(
            store = store, database = db,
            isActiveRosterDevice = { id -> bobActive && id.contentEquals(bobDevice) },
            originTransportPubKey = { id -> if (id.contentEquals(bobDevice)) bobTransport.publicKey else null },
            wallNowSec = { 50_000L },
        )

        fun encryptedTicket(kind: PushTicket.Kind, tidByte: Int, ageSec: Long = 0, callId: ByteArray? = null): ByteArray {
            val t = PushTicketCodec.createSigned(
                ticketId = ByteArray(16) { tidByte.toByte() }, kind = kind, originDeviceId = bobDevice,
                callSessionId = if (kind == PushTicket.Kind.CALL_INVITE) (callId ?: ByteArray(16) { 9 }) else null,
                createdAtUnixSec = 50_000L - ageSec, endpointHints = ByteArray(0), privateSeed32 = bobTransport.privateSeed,
            )
            return PushCrypto.encryptWithFreshEphemeral(receiverPub, auth, PushCrypto.generateSalt(), t.encode())
        }

        // Valid chat wake decrypted inside our coordinator (UnifiedPush connector has encrypted content).
        val r1 = intake.handlePush("main", encryptedTicket(PushTicket.Kind.CHAT_WAKE, 1), connectorDecrypted = false)
        assertTrue("r1=$r1", r1 is PushWakeResult.SyncWake)
        assertEquals(1, db.inviteDao().seenTicketCount(ByteArray(16) { 1 }))

        // Same ticket re-encrypted with fresh RFC 8291 ephemeral & salt still rejected as replay.
        val replayFreshEnc = encryptedTicket(PushTicket.Kind.CHAT_WAKE, 1)
        val r2 = intake.handlePush("main", replayFreshEnc, connectorDecrypted = false)
        assertEquals(PushWakeResult.Dropped(DropReason.REJECTED_TICKET, ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED), r2)

        // Fresh chat ticket with same content delivered after connector already decrypted works once.
        val tPlain = PushTicketCodec.createSigned(
            ByteArray(16) { 2 }, PushTicket.Kind.CHAT_WAKE, bobDevice, null, 50_000, ByteArray(0), bobTransport.privateSeed,
        ).encode()
        assertTrue(intake.handlePush("main", tPlain, connectorDecrypted = true) is PushWakeResult.SyncWake)
        assertTrue(intake.handlePush("main", tPlain, connectorDecrypted = true) is PushWakeResult.Dropped)

        // CALL_INVITE fresh -> CallRingWake; >45s stale call -> dropped expired (no ring spam on stale).
        val freshCall = intake.handlePush("main", encryptedTicket(PushTicket.Kind.CALL_INVITE, 3), connectorDecrypted = false)
        assertTrue(freshCall is PushWakeResult.CallRingWake)
        assertEquals(16, (freshCall as PushWakeResult.CallRingWake).callSessionId.size)
        val staleCall = intake.handlePush("main", encryptedTicket(PushTicket.Kind.CALL_INVITE, 4, ageSec = 46), connectorDecrypted = false)
        assertEquals(PushWakeResult.Dropped(DropReason.REJECTED_TICKET, ErrorCode.PUSH_TICKET_REPLAY_OR_EXPIRED), staleCall)

        // Revoked sender rejected and not marked as valid.
        bobActive = false
        val revokedRes = intake.handlePush("main", encryptedTicket(PushTicket.Kind.CHAT_WAKE, 5), connectorDecrypted = false)
        assertTrue(revokedRes is PushWakeResult.Dropped)
        assertEquals(0, db.inviteDao().seenTicketCount(ByteArray(16) { 5 }))

        // Garbage body fails decrypt cleanly.
        assertEquals(PushWakeResult.Dropped(DropReason.DECRYPT_FAILED), intake.handlePush("main", ByteArray(400), connectorDecrypted = false))
    }
}
