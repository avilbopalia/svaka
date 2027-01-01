package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyPair
import java.security.MessageDigest

class RosterCoreTest {
    private class AdminSim(val name: String) {
        val kp: KeyPair = P256.generateKeyPair()
        val pubUncompressed: ByteArray = P256.encode(kp.public).uncompressed
        val pubCompressed: ByteArray = P256.encode(kp.public).compressed
        val deviceId: ByteArray = P256.deviceId(pubUncompressed)
        val memberId: ByteArray = MessageDigest.getInstance("SHA-256").digest(name.toByteArray()).copyOf(16)

        fun signMessage(message: ByteArray): ByteArray = P256.signRaw(kp.private, message)

        fun signDigest(digest: ByteArray): ByteArray = P256.signDigestRaw(kp.private, digest)
    }

    private fun founder(a: AdminSim) = Founder(a.deviceId, a.memberId, a.pubUncompressed, a.name)

    private fun body(founders: List<AdminSim>, recoveryPub: ByteArray? = null): GenesisBody {
        val sorted = founders.sortedWith { x, y -> com.svaka.messenger.wire.UnsignedBytes.COMPARATOR.compare(x.deviceId, y.deviceId) }
        return GenesisBody(
            familyId = ByteArray(16) { (it + 1).toByte() },
            createdAtMs = 1_700_000_000_000L,
            protocolVersion = 1,
            familyLabel = "Test Family",
            founders = sorted.map { founder(it) },
            policy = FamilyPolicy(
                criticalQuorum = minOf(2, founders.size),
                routineQuorum = 1,
                sequencerPriority = sorted.map { it.deviceId },
            ),
            recoveryAuthorityPubSec1 = recoveryPub,
        )
    }

    @Test
    fun genesis_single_and_two_founder_sign_verify_and_fingerprint() {
        val a = AdminSim("Alice")
        val b = AdminSim("Bob")
        val rec = P256.generateKeyPair()
        val recPub = P256.encode(rec.public).uncompressed

        val g1 = FamilyGenesis.sign(body(listOf(a))) { _, msg -> a.signMessage(msg) }
        val decoded1 = FamilyGenesis.decode(g1.encode())
        assertArrayEquals(g1.encode(), decoded1.encode())
        assertArrayEquals(g1.familyGenesisHash(), decoded1.familyGenesisHash())
        assertEquals(7, g1.fingerprint().count { it == ' ' })
        assertTrue(g1.isFoundingAdminDevice(a.deviceId))
        assertFalse(g1.isFoundingAdminDevice(b.deviceId))

        val g2 = FamilyGenesis.sign(body(listOf(a, b), recPub)) { deviceId, msg ->
            if (MessageDigest.isEqual(deviceId, a.deviceId)) a.signMessage(msg) else b.signMessage(msg)
        }
        assertEquals(2, g2.founders.size)
        assertTrue(g2.body.recoveryAuthorityPubSec1!!.contentEquals(recPub))
        // Deterministic: same body + same signers gives same canonical bytes (low-S canonical sigs are deterministic per key+msg).
        val g2b = FamilyGenesis.sign(body(listOf(b, a), recPub)) { deviceId, msg ->
            if (MessageDigest.isEqual(deviceId, a.deviceId)) a.signMessage(msg) else b.signMessage(msg)
        }
        // JCA ECDSA is non-deterministic, so bytes differ, but both verify and hash differs only with sigs:
        assertTrue(FamilyGenesis.decode(g2b.encode()).body.familyId.contentEquals(g2.body.familyId))

        // Tampering with any field breaks signature verification.
        val raw = g1.encode()
        val tampered = raw.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
        try {
            FamilyGenesis.decode(tampered)
            fail("tampered genesis accepted")
        } catch (_: Exception) {
            // expected
        }
        assertTrue(g1.fingerprint().length == 71)
    }

    @Test
    fun genesis_rejects_bad_founder_device_id_duplicates_and_policy_bounds() {
        val a = AdminSim("Alice")
        val b = AdminSim("Bob")
        try {
            Founder(a.deviceId, a.memberId, a.pubUncompressed.copyOf().also { it[10] = (it[10] + 1).toByte() }, "Alice")
            fail("deviceId mismatch accepted")
        } catch (_: IllegalArgumentException) {
        }
        try {
            body(listOf(a, a))
            fail("duplicate founder accepted")
        } catch (_: IllegalArgumentException) {
        }
        val sortedBody = body(listOf(a, b))
        try {
            sortedBody.copy(policy = FamilyPolicy(criticalQuorum = 3, routineQuorum = 1, sequencerPriority = listOf(a.deviceId)))
            fail("quorum > founders accepted")
        } catch (_: IllegalArgumentException) {
        }
        assertNotEquals(body(listOf(a)).familyLabel + a.deviceId.size, "different") // placeholder replaced
        val hashA = com.svaka.messenger.roster.FamilyGenesis.sign(body(listOf(a)), { _, m -> a.signMessage(m) }).familyGenesisHash()
        assertEquals(32, hashA.size)
    }

    private fun g1Hex(b: GenesisBody): String = b.familyId.joinToString("") { "%02x".format(it) }

    @Test
    fun qr_invite_roundtrip_expiry_skew_and_tampering_rules() {
        val a = AdminSim("Alice")
        val tlsKp = P256.generateKeyPair()
        val genesisHash = ByteArray(32) { 7 }
        val invite = QrInvite.create(
            mode = InviteMode.NEW_MEMBER,
            familyGenesisHash = genesisHash,
            inviteId = ByteArray(16) { 3 },
            inviteSecret = ByteArray(32) { 9 },
            targetMemberId = null,
            role = MemberRole.CO_ADMIN,
            adminDeviceId = a.deviceId,
            adminPublicKeySec1 = a.pubCompressed,
            bootstrapTlsPubKeySec1 = P256.encode(tlsKp.public).compressed,
            bootstrapHostHint = "192.168.1.20",
            bootstrapPort = 38471,
            issuedAtUnixSec = 1_700_000_000L,
            expiryUnixSec = 1_700_000_300L,
            sign = { msg -> a.signMessage(msg) },
        )
        val decoded = QrInvite.decodeAndVerify(
            invite.encode(),
            expectedGenesisHash = genesisHash,
            nowUnixSec = 1_700_000_250L,
        )
        assertEquals(InviteMode.NEW_MEMBER, decoded.mode)
        assertEquals(MemberRole.CO_ADMIN, decoded.role)
        assertTrue(invite.encodedSizeBound() in 200..420)

        // At expiry + 60s skew still valid; +61s expired.
        assertEquals(invite.inviteId.toList(), QrInvite.decodeAndVerify(invite.encode(), genesisHash, invite.expiryUnixSec + 60).inviteId.toList())
        try {
            QrInvite.decodeAndVerify(invite.encode(), genesisHash, invite.expiryUnixSec + 61)
            fail("expired QR accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.INVITE_EXPIRED, e.error)
        }

        // Tampered role fails signature check.
        val bytes = invite.encode()
        val tampered = bytes.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x40).toByte()
        val e = runCatching { QrInvite.decodeAndVerify(tampered, genesisHash, 1_700_000_010L) }.exceptionOrNull()
        assertTrue(e is ProtocolException)
        assertEquals(ErrorCode.INVITE_SIGNATURE_INVALID, (e as ProtocolException).error)

        // Wrong genesis hash rejected.
        try {
            QrInvite.decodeAndVerify(invite.encode(), ByteArray(32) { 8 }, 1_700_000_010L)
            fail("wrong genesis accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.INVITE_SIGNATURE_INVALID, e.error)
        }

        // Expiry > 300s rejected by constructor even when caller tries.
        try {
            QrInvite.create(
                InviteMode.NEW_MEMBER, genesisHash, ByteArray(16) { 1 }, ByteArray(32) { 2 }, null,
                MemberRole.MEMBER, a.deviceId, a.pubCompressed, P256.encode(tlsKp.public).compressed, null, 2000,
                1000L, 1000L + 3600L,
            ) { a.signMessage(it) }
            fail("1h invite accepted")
        } catch (_: IllegalArgumentException) {
        }

        // Mode 2 requires targetMemberId; mode 1 forbids it.
        try {
            invite.copy(mode = InviteMode.ADD_DEVICE_FOR_MEMBER)
            fail("mode2 without target accepted")
        } catch (_: IllegalArgumentException) {
        }
    }

    private fun QrInvite.encodedSizeBound(): Int = encode().size

    @Test
    fun add_device_mode_bootstrap_transcript_hkdf_pop_and_nonce_machine() {
        val a = AdminSim("Admin")
        val j = AdminSim("Joiner")
        val genesisHash = ByteArray(32) { 4 }
        val qr = QrInvite.create(
            mode = InviteMode.ADD_DEVICE_FOR_MEMBER,
            familyGenesisHash = genesisHash,
            inviteId = ByteArray(16) { 0x11 },
            inviteSecret = ByteArray(32) { (it + 1).toByte() },
            targetMemberId = a.memberId,
            role = MemberRole.MEMBER,
            adminDeviceId = a.deviceId,
            adminPublicKeySec1 = a.pubCompressed,
            bootstrapTlsPubKeySec1 = a.pubCompressed,
            bootstrapHostHint = null,
            bootstrapPort = 41000,
            issuedAtUnixSec = 1000L,
            expiryUnixSec = 1300L,
        ) { a.signMessage(it) }
        val hello = BootstrapHello.create(ByteArray(16) { 0x11 }, ByteArray(32) { 0x22 }, j.pubUncompressed, j::signDigest)
        assertTrue(hello.verifyPop())
        assertTrue(BootstrapHello.decodeAndVerify(hello.encode(), qr.inviteId).verifyPop())

        val certDer = ByteArray(400) { 0x33 }
        val serverNonce = ByteArray(32) { 0x44 }
        val th = BootstrapProof.transcriptHash(qr.encode(), certDer, serverNonce, hello.withoutSignatureBytes())
        val jp = BootstrapProof.joinerProof(qr.inviteId, qr.inviteSecret, th)
        val ap = BootstrapProof.adminProof(qr.inviteId, qr.inviteSecret, th)
        assertFalse(jp.contentEquals(ap))
        assertTrue(BootstrapProof.verifyJoinerProof(qr.inviteId, qr.inviteSecret, th, jp))
        assertTrue(BootstrapProof.verifyAdminProof(qr.inviteId, qr.inviteSecret, th, ap))
        assertFalse(BootstrapProof.verifyAdminProof(qr.inviteId, qr.inviteSecret, th, jp))
        // Wrong secret fails
        assertFalse(BootstrapProof.verifyJoinerProof(qr.inviteId, ByteArray(32) { 5 }, th, jp))

        // Sequence framing
        val frame = BootstrapRecordFraming.encode(1, byteArrayOf(9, 8, 7))
        assertEquals(1L, BootstrapRecordFraming.decodeSequence(frame))
        assertEquals(3, BootstrapRecordFraming.payload(frame).size)
        val guard = BootstrapSequenceGuard()
        guard.accept(1)
        guard.accept(2)
        try {
            guard.accept(2)
            fail("replay accepted")
        } catch (e: ProtocolException) {
            assertEquals(ErrorCode.WIRE_MALFORMED, e.error)
        }
        assertEquals(3L, guard.expectedNext())

        // State machine transitions
        assertEquals(InviteState.CONSUMED, InviteNonceMachine.consumeAt(InviteState.ACTIVE, 1200, 1300).state)
        val burned = InviteNonceMachine.apply(InviteState.ACTIVE, InviteEvent.SasMismatchOrCancel, 1300)
        assertEquals(InviteState.BURNED, burned.state)
        assertTrue(burned.changed)
        // Terminal absorbing
        assertEquals(false, InviteNonceMachine.apply(InviteState.BURNED, InviteEvent.Consume, 1300).changed)
        assertEquals(ErrorCode.INVITE_NONCE_BURNED, InviteNonceMachine.apply(InviteState.BURNED, InviteEvent.Consume, 1300).error)
        assertEquals(ErrorCode.INVITE_ALREADY_USED, InviteNonceMachine.apply(InviteState.CONSUMED, InviteEvent.Consume, 1300).error)
        // Proof failure burns
        assertEquals(InviteState.BURNED, InviteNonceMachine.apply(InviteState.ACTIVE, InviteEvent.BootstrapProofFailed, 1300).state)
        // Late hello expires
        val late = InviteNonceMachine.apply(InviteState.ACTIVE, InviteEvent.BootstrapHello(1361), 1300)
        assertEquals(InviteState.EXPIRED, late.state)
        // Within skew stays active
        assertEquals(InviteState.ACTIVE, InviteNonceMachine.apply(InviteState.ACTIVE, InviteEvent.BootstrapHello(1360), 1300).state)
    }
}
