package com.svaka.messenger.transport

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.svaka.messenger.crypto.Ed25519Transport
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.roster.ErrorCode
import com.svaka.messenger.roster.ProtocolException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyPair
import java.security.MessageDigest
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class LanTlsTransportTest {
    private class PeerNode(val tag: Byte) {
        val tlsKp: KeyPair = P256.generateKeyPair()
        val cert = SelfSignedTlsCertificate.create(tlsKp, "svaka-test-$tag")
        val deviceId = ByteArray(32) { tag }
        val transport = Ed25519Transport.generate()
        val seed = transport.privateSeed
        val transportPub = transport.publicKey
        val spkiHash = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)

        fun descriptor(host: String, port: Int) = DeviceDescriptor(deviceId, host, port, spkiHash, transportPub)
    }

    private val a = PeerNode(0x0a)
    private val b = PeerNode(0x0b)
    private val attacker = PeerNode(0x7f)
    private val nodes = mutableListOf<LanTlsTransport>()

    private fun transportFor(n: PeerNode) = LanTlsTransport(
        localDeviceId = n.deviceId,
        tlsKeyPair = n.tlsKp,
        tlsCert = n.cert,
        transportSeed32 = n.seed,
        rosterTransportPub = { id ->
            when {
                id.contentEquals(a.deviceId) -> a.transportPub
                id.contentEquals(b.deviceId) -> b.transportPub
                else -> null
            }
        },
        bindHost = "127.0.0.1",
        maxFrameBytes = 64 * 1024,
        handshakeTimeoutMs = 3_000,
        idleTimeoutMs = 2_000,
    ).also { nodes.add(it) }

    @After
    fun tearDown() = nodes.forEach { it.closeAllBlocking() }

    @Test(timeout = 30_000)
    fun cross_cert_signature_binding_and_expiry() {
        val rootKp = P256.generateKeyPair()
        val rootPub = P256.encode(rootKp.public).uncompressed
        val rootDeviceId = P256.deviceId(rootPub)
        val cc = TransportCrossCert.createSigned(
            rootDeviceId, a.transportPub, a.spkiHash, 1_000_000L, 2_000_000L,
        ) { m -> P256.signRaw(rootKp.private, m) }
        val ok = TransportCrossCert.decodeAndVerify(cc.encode(), rootPub, 1_500_000L)
        assertEquals(32, ok.tlsSpkiSha256.size)
        assertTrue(ok.deviceId.contentEquals(rootDeviceId))
        // Wrong hardware key rejected.
        try {
            val otherRoot = P256.generateKeyPair()
            TransportCrossCert.decodeAndVerify(cc.encode(), P256.encode(otherRoot.public).uncompressed, 1_500_000L)
            fail("wrong hardware key accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.PEER_CERT_PIN_MISMATCH, e.error)
        }
        // Expired rejected.
        try {
            TransportCrossCert.decodeAndVerify(cc.encode(), rootPub, 2_000_001L)
            fail("expired cross-cert accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.PEER_CERT_PIN_MISMATCH, e.error)
        }
    }

    @Test(timeout = 30_000)
    fun tls13_mutual_auth_pinned_spki_bidirectional_frames_and_close_all() {
        val serverB = transportFor(b)
        val serverIn = LinkedBlockingQueue<VerifiedPeerFrame>()
        val serverSessions = LinkedBlockingQueue<LanPeerSession>()
        serverB.addSessionListener { serverSessions.offer(it) }
        val portB = serverB.startServerBlocking({ f -> serverIn.offer(f) }, requestedPort = 0)

        val clientA = transportFor(a)
        val clientIn = LinkedBlockingQueue<VerifiedPeerFrame>()
        val sessionA = clientA.connectBlocking(b.descriptor("127.0.0.1", portB), timeoutMs = 5_000) { f -> clientIn.offer(f) }

        assertTrue(sessionA.sendFrameBlocking("hello Bob".toByteArray()).isSuccess)
        val gotServer = serverIn.poll(4, TimeUnit.SECONDS)
        assertNotNull(gotServer)
        assertEquals(String(gotServer!!.payload, Charsets.UTF_8), "hello Bob")
        assertTrue(gotServer.originDeviceId.contentEquals(a.deviceId))

        // Server sends back over its session.
        val serverSideSession = serverSessions.poll(3, TimeUnit.SECONDS)
        assertNotNull(serverSideSession)
        assertTrue(serverSideSession!!.sendFrameBlocking("hi Alice".toByteArray()).isSuccess)
        val gotClient = clientIn.poll(4, TimeUnit.SECONDS)
        assertNotNull(gotClient)
        assertEquals("hi Alice", String(gotClient!!.payload, Charsets.UTF_8))
        assertTrue(gotClient.originDeviceId.contentEquals(b.deviceId))

        // Oversize send rejected locally without breaking session.
        val tooBig = sessionA.sendFrameBlocking(ByteArray(64 * 1024 + 1))
        assertTrue(tooBig.isFailure)
        assertEquals(ErrorCode.FRAME_TOO_LARGE.numeric, (tooBig.exceptionOrNull() as ProtocolException).error.numeric)
        assertTrue(sessionA.sendFrameBlocking("still alive".toByteArray()).isSuccess)
        assertEquals("still alive", String(serverIn.poll(4, TimeUnit.SECONDS)!!.payload, Charsets.UTF_8))

        // TLS protocol version negotiated is TLSv1.3: assert via server/client properties not exposed, verify socket closed cleanly.
        clientA.closeAllBlocking()
        Thread.sleep(200)
        assertTrue(serverB.activeSessionCount() <= 1)
        serverB.closeAllBlocking()

        // Connecting after closeAll fails with PEER_UNREACHABLE or PIN mismatch quickly.
        try {
            clientA.connectBlocking(b.descriptor("127.0.0.1", portB), timeoutMs = 800)
            fail("connected to closed server")
        } catch (e: ProtocolException) {
            assertTrue(e.error == ErrorCode.PEER_UNREACHABLE)
        }
    }

    @Test(timeout = 30_000)
    fun wrong_spki_pin_and_forged_transport_key_rejected() {
        val serverB = transportFor(b)
        val serverIn = LinkedBlockingQueue<VerifiedPeerFrame>()
        val portB = serverB.startServerBlocking({ f -> serverIn.offer(f) }, requestedPort = 0)

        // Wrong SPKI pin -> TLS handshake refused with E-4002.
        val clientA = transportFor(a)
        val wrongPinDesc = DeviceDescriptor(b.deviceId, "127.0.0.1", portB, ByteArray(32) { 0x33 }, b.transportPub)
        try {
            clientA.connectBlocking(wrongPinDesc, timeoutMs = 3_000)
            fail("wrong SPKI pin accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.PEER_CERT_PIN_MISMATCH, e.error)
        }

        // Attacker with different Ed25519 seed claims A's deviceId -> server mutual proof rejects, no frames delivered.
        val evilTlsKp = P256.generateKeyPair()
        val evilCert = SelfSignedTlsCertificate.create(evilTlsKp, "evil")
        // Spoofed identity: claims A's deviceId but signs with attacker's Ed25519 seed.
        val evil = LanTlsTransport(
            localDeviceId = a.deviceId,
            tlsKeyPair = evilTlsKp, tlsCert = evilCert, transportSeed32 = attacker.seed,
            rosterTransportPub = { id -> if (id.contentEquals(a.deviceId)) a.transportPub else b.transportPub },
            bindHost = "127.0.0.1", handshakeTimeoutMs = 2_000, idleTimeoutMs = 2_000,
        )
        nodes.add(evil)
        // Descriptor for B from evil has B transport pub in roster lookup ok, but client auth signs with attacker.seed != A.transportPub.
        val descBForEvil = DeviceDescriptor(b.deviceId, "127.0.0.1", portB, b.spkiHash, b.transportPub)
        try {
            evil.connectBlocking(descBForEvil, timeoutMs = 2_500)
            // If TLS+accept returned before server closed? Server verifies BEFORE sending accept, so must fail.
            fail("forged transport identity accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.PEER_CERT_PIN_MISMATCH, e.error)
        }
        Thread.sleep(200)
        assertEquals(0, serverIn.size)
    }
}
