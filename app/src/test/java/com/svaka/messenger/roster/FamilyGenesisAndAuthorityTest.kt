package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.testutil.TestHelpers
import com.svaka.messenger.wire.UnsignedBytes
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class FamilyGenesisAndAuthorityTest {
    @Test
    fun genesisCanonicalRoundTripAndTamperRejection() {
        val kp = P256.generateKeyPair()
        val genesis = TestHelpers.makeSignedGenesis(founderKeyPair = kp)
        val bytes = genesis.encode()
        val decoded = FamilyGenesis.decode(bytes)
        assertArrayEquals(genesis.familyGenesisHash(), decoded.familyGenesisHash())
        assertEquals(genesis.fingerprint(), decoded.fingerprint())
        assertTrue(decoded.isFoundingAdminDevice(genesis.founders[0].deviceId))

        val tampered = bytes.copyOf().also { it[it.size - 2] = (it[it.size - 2].toInt() xor 0x55).toByte() }
        assertThrows(ProtocolException::class.java) { FamilyGenesis.decode(tampered) }
    }

    @Test
    fun governanceVerifierEnforcesDistinctAdminQuorumAndProtectsLastAdmin() {
        val admin1Kp1 = P256.generateKeyPair()
        val admin1Kp2 = P256.generateKeyPair()
        val admin2Kp = P256.generateKeyPair()
        val memberKp = P256.generateKeyPair()
        val recoveryKp = P256.generateKeyPair()

        val admin1Pub1 = P256.encode(admin1Kp1.public).uncompressed
        val admin1Pub2 = P256.encode(admin1Kp2.public).uncompressed
        val admin2Pub = P256.encode(admin2Kp.public).uncompressed
        val memberPub = P256.encode(memberKp.public).uncompressed
        val recoveryPub = P256.encode(recoveryKp.public).uncompressed

        val admin1Dev1 = P256.deviceId(admin1Pub1)
        val admin1Dev2 = P256.deviceId(admin1Pub2)
        val admin2Dev = P256.deviceId(admin2Pub)
        val memberDev = P256.deviceId(memberPub)

        val admin1Member = TestHelpers.deterministicBytes(16, 0x01)
        val admin2Member = TestHelpers.deterministicBytes(16, 0x02)
        val regularMember = TestHelpers.deterministicBytes(16, 0x03)

        val genesisHash = TestHelpers.deterministicBytes(32, 0xaa)
        val state = RosterStateView(
            members = listOf(
                RosterMemberView(admin1Member, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(admin2Member, MemberRole.CO_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(regularMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
            ),
            devices = listOf(
                RosterDeviceView(admin1Dev1, admin1Member, admin1Pub1, DeviceStatus.ACTIVE),
                RosterDeviceView(admin1Dev2, admin1Member, admin1Pub2, DeviceStatus.ACTIVE),
                RosterDeviceView(admin2Dev, admin2Member, admin2Pub, DeviceStatus.ACTIVE),
                RosterDeviceView(memberDev, regularMember, memberPub, DeviceStatus.ACTIVE),
            ),
            policy = FamilyPolicy(criticalQuorum = 2, routineQuorum = 1, sequencerPriority = listOf(admin1Dev1)),
            genesisHash = genesisHash,
            recoveryAuthorityPubSec1 = recoveryPub,
        )

        // Anti-Sybil: 2 devices owned by the SAME admin1Member cannot satisfy criticalQuorum = 2!
        val demoteRec = GovernanceRecord(
            action = GovernanceAction.DEMOTE_CO_ADMIN,
            familyGenesisHash = genesisHash,
            actorDeviceId = admin1Dev1,
            targetMemberId = admin2Member,
            targetDeviceId = null,
            newRole = MemberRole.MEMBER,
            quorumParameter = 0,
            issuedAtMs = 1_000L,
            nonce = TestHelpers.deterministicBytes(16, 0x55),
        )
        val sybilEnv = GovernanceEnvelope(
            demoteRec,
            listOf(
                GovernanceVerifier.signWithDevice(demoteRec, admin1Dev1) { P256.signRaw(admin1Kp1.private, it) },
                GovernanceVerifier.signWithDevice(demoteRec, admin1Dev2) { P256.signRaw(admin1Kp2.private, it) },
            ),
        )
        val sybilVerdict = GovernanceVerifier.verifyAction(sybilEnv, state)
        assertTrue(sybilVerdict is AuthorityVerdict.Denied)
        assertEquals(ErrorCode.QUORUM_INSUFFICIENT, (sybilVerdict as AuthorityVerdict.Denied).code)

        // Two distinct admin members satisfy criticalQuorum = 2
        val quorumEnv = GovernanceEnvelope(
            demoteRec,
            listOf(
                GovernanceVerifier.signWithDevice(demoteRec, admin1Dev1) { P256.signRaw(admin1Kp1.private, it) },
                GovernanceVerifier.signWithDevice(demoteRec, admin2Dev) { P256.signRaw(admin2Kp.private, it) },
            ),
        )
        assertEquals(AuthorityVerdict.Allowed, GovernanceVerifier.verifyAction(quorumEnv, state))

        // Recovery succession requires signature by genesis recovery key
        val recRecord = GovernanceRecord(
            action = GovernanceAction.ADMIN_RECOVERY_SUCCESSION,
            familyGenesisHash = genesisHash,
            actorDeviceId = memberDev,
            targetMemberId = regularMember,
            targetDeviceId = memberDev,
            newRole = null,
            quorumParameter = 0,
            issuedAtMs = 2_000L,
            nonce = TestHelpers.deterministicBytes(16, 0x66),
        )
        val recSig = P256.signRaw(recoveryKp.private, recRecord.signingBytes())
        val recEnv = GovernanceEnvelope(recRecord, listOf(GovernanceVerifier.recoverySignaturePair(recoveryPub, recSig)))
        assertEquals(AuthorityVerdict.Allowed, GovernanceVerifier.verifyAction(recEnv, state))

        // Cannot revoke the last active admin device in a 1-admin family
        val soloAdminState = RosterStateView(
            members = listOf(
                RosterMemberView(admin1Member, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(regularMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
            ),
            devices = listOf(
                RosterDeviceView(admin1Dev1, admin1Member, admin1Pub1, DeviceStatus.ACTIVE),
                RosterDeviceView(memberDev, regularMember, memberPub, DeviceStatus.ACTIVE),
            ),
            policy = FamilyPolicy(1, 1, listOf(admin1Dev1)),
            genesisHash = genesisHash,
        )
        val selfRevoke = GovernanceRecord(
            action = GovernanceAction.REVOKE_DEVICE,
            familyGenesisHash = genesisHash,
            actorDeviceId = admin1Dev1,
            targetMemberId = admin1Member,
            targetDeviceId = admin1Dev1,
            newRole = null,
            quorumParameter = 0,
            issuedAtMs = 3_000L,
            nonce = TestHelpers.deterministicBytes(16, 0x77),
        )
        val selfRevokeEnv = GovernanceEnvelope(
            selfRevoke,
            listOf(GovernanceVerifier.signWithDevice(selfRevoke, admin1Dev1) { P256.signRaw(admin1Kp1.private, it) }),
        )
        assertTrue(GovernanceVerifier.verifyAction(selfRevokeEnv, soloAdminState) is AuthorityVerdict.Denied)

        // Ensure sorted signatures obey UnsignedBytes
        assertTrue(UnsignedBytes.COMPARATOR.compare(admin1Dev1, admin2Dev) != 0)
    }
}
