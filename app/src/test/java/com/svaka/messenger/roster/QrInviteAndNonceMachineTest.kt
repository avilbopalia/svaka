package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.testutil.TestHelpers
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class QrInviteAndNonceMachineTest {
    @Test
    fun qrInviteCreateDecodeAndTamperExpiryRejections() {
        val adminKp = P256.generateKeyPair()
        val adminPub = P256.encode(adminKp.public)
        val adminDevId = P256.deviceId(adminPub.uncompressed)
        val tlsPub = P256.encode(P256.generateKeyPair().public).compressed
        val genesisHash = TestHelpers.deterministicBytes(32, 0x10)
        val issued = 1_700_000_000L

        val invite = QrInvite.create(
            mode = InviteMode.NEW_MEMBER,
            familyGenesisHash = genesisHash,
            inviteId = TestHelpers.deterministicBytes(16, 0x20),
            inviteSecret = TestHelpers.deterministicBytes(32, 0x30),
            targetMemberId = null,
            role = MemberRole.CO_ADMIN,
            adminDeviceId = adminDevId,
            adminPublicKeySec1 = adminPub.compressed,
            bootstrapTlsPubKeySec1 = tlsPub,
            bootstrapHostHint = "192.168.1.42",
            bootstrapPort = 8443,
            issuedAtUnixSec = issued,
            expiryUnixSec = issued + 300L,
        ) { P256.signRaw(adminKp.private, it) }

        val encoded = invite.encode()
        val decoded = QrInvite.decodeAndVerify(encoded, genesisHash, issued + 120L, adminDevId)
        assertArrayEquals(invite.inviteId, decoded.inviteId)
        assertEquals(MemberRole.CO_ADMIN, decoded.role)

        // Wrong genesis hash -> INVITE_SIGNATURE_INVALID
        val wrongGenesis = assertThrows(ProtocolException::class.java) {
            QrInvite.decodeAndVerify(encoded, TestHelpers.deterministicBytes(32, 0x99), issued + 10L)
        }
        assertEquals(ErrorCode.INVITE_SIGNATURE_INVALID, wrongGenesis.error)

        // Expired past 60s skew -> INVITE_EXPIRED
        val expired = assertThrows(ProtocolException::class.java) {
            QrInvite.decodeAndVerify(encoded, genesisHash, issued + 300L + 61L)
        }
        assertEquals(ErrorCode.INVITE_EXPIRED, expired.error)

        // Tampered byte -> INVITE_SIGNATURE_INVALID
        val tampered = encoded.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        val sigBad = assertThrows(ProtocolException::class.java) {
            QrInvite.decodeAndVerify(tampered, genesisHash, issued + 10L)
        }
        assertEquals(ErrorCode.INVITE_SIGNATURE_INVALID, sigBad.error)

        // Lifetime > 300s forbidden
        assertThrows(IllegalArgumentException::class.java) {
            QrInvite.create(
                mode = InviteMode.NEW_MEMBER,
                familyGenesisHash = genesisHash,
                inviteId = TestHelpers.deterministicBytes(16, 0x20),
                inviteSecret = TestHelpers.deterministicBytes(32, 0x30),
                targetMemberId = null,
                role = MemberRole.MEMBER,
                adminDeviceId = adminDevId,
                adminPublicKeySec1 = adminPub.compressed,
                bootstrapTlsPubKeySec1 = tlsPub,
                bootstrapHostHint = null,
                bootstrapPort = 8443,
                issuedAtUnixSec = issued,
                expiryUnixSec = issued + 301L,
            ) { P256.signRaw(adminKp.private, it) }
        }
    }

    @Test
    fun inviteNonceMachineTransitionsAndAbsorbingTerminalStates() {
        val expiry = 1_700_000_300L
        val initial = InviteNonceMachine.initial(1_700_000_000L)
        assertEquals(InviteState.ACTIVE, initial)

        // Attestation failure keeps nonce ACTIVE for retry
        val attFail = InviteNonceMachine.apply(initial, InviteEvent.AttestationFailed, expiry)
        assertEquals(InviteState.ACTIVE, attFail.state)
        assertFalse(attFail.changed)
        assertEquals(ErrorCode.ATTESTATION_CHAIN_UNTRUSTED, attFail.error)

        // Bootstrap proof failure burns immediately
        val proofFail = InviteNonceMachine.apply(initial, InviteEvent.BootstrapProofFailed, expiry)
        assertEquals(InviteState.BURNED, proofFail.state)
        assertTrue(proofFail.changed)
        assertEquals(ErrorCode.BOOTSTRAP_PSK_PROOF_FAILED, proofFail.error)

        // Terminal states are absorbing
        val afterBurn = InviteNonceMachine.consumeAt(InviteState.BURNED, 1_700_000_050L, expiry)
        assertEquals(InviteState.BURNED, afterBurn.state)
        assertFalse(afterBurn.changed)
        assertEquals(ErrorCode.INVITE_NONCE_BURNED, afterBurn.error)

        // SAS mismatch / cancel burns immediately
        val sasFail = InviteNonceMachine.apply(initial, InviteEvent.SasMismatchOrCancel, expiry)
        assertEquals(InviteState.BURNED, sasFail.state)
        assertEquals(ErrorCode.SAS_MISMATCH_OR_CANCELLED, sasFail.error)

        // Consume within expiry transitions to CONSUMED, then rejects replay
        val consumed = InviteNonceMachine.consumeAt(initial, expiry + 60L, expiry)
        assertEquals(InviteState.CONSUMED, consumed.state)
        assertTrue(consumed.changed)
        val replay = InviteNonceMachine.consumeAt(consumed.state, expiry, expiry)
        assertEquals(InviteState.CONSUMED, replay.state)
        assertEquals(ErrorCode.INVITE_ALREADY_USED, replay.error)

        // Consume after expiry + skew transitions to EXPIRED
        val expiredStep = InviteNonceMachine.consumeAt(initial, expiry + 61L, expiry)
        assertEquals(InviteState.EXPIRED, expiredStep.state)
        assertEquals(ErrorCode.INVITE_EXPIRED, expiredStep.error)
    }
}
