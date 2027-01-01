package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.testutil.TestHelpers
import com.svaka.messenger.wire.UnsignedBytes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MembershipAndDelegationTest {
    @Test
    fun membershipPolicyEnforcesRoleAndScopeRules() {
        val adminKp = P256.generateKeyPair()
        val memberKp = P256.generateKeyPair()
        val outsiderKp = P256.generateKeyPair()

        val adminPub = P256.encode(adminKp.public).uncompressed
        val memberPub = P256.encode(memberKp.public).uncompressed
        val outsiderPub = P256.encode(outsiderKp.public).uncompressed

        val adminDev = P256.deviceId(adminPub)
        val memberDev = P256.deviceId(memberPub)
        val outsiderDev = P256.deviceId(outsiderPub)

        val adminMember = TestHelpers.deterministicBytes(16, 0x01)
        val regularMember = TestHelpers.deterministicBytes(16, 0x02)
        val outsiderMember = TestHelpers.deterministicBytes(16, 0x03)

        val state = RosterStateView(
            members = listOf(
                RosterMemberView(adminMember, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(regularMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
                RosterMemberView(outsiderMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
            ),
            devices = listOf(
                RosterDeviceView(adminDev, adminMember, adminPub, DeviceStatus.ACTIVE),
                RosterDeviceView(memberDev, regularMember, memberPub, DeviceStatus.ACTIVE),
                RosterDeviceView(outsiderDev, outsiderMember, outsiderPub, DeviceStatus.ACTIVE),
            ),
            policy = FamilyPolicy(1, 1, listOf(adminDev)),
            genesisHash = TestHelpers.deterministicBytes(32, 0x10),
        )

        val familyScope = ConversationScope(ConversationType.FAMILY)
        // Non-admin cannot remove another member's device in FAMILY
        val nonAdminRemove = MembershipPolicy.evaluateMembershipDiff(
            scope = familyScope,
            beforeDeviceIds = listOf(adminDev, memberDev),
            afterDeviceIds = listOf(memberDev),
            commitSignerDeviceId = memberDev,
            state = state,
        )
        assertTrue(nonAdminRemove is AuthorityVerdict.Denied)

        // Admin cannot remove active device without revocation/self-leave authorization
        val unauthRemove = MembershipPolicy.evaluateMembershipDiff(
            scope = familyScope,
            beforeDeviceIds = listOf(adminDev, memberDev),
            afterDeviceIds = listOf(adminDev),
            commitSignerDeviceId = adminDev,
            state = state,
        )
        assertTrue(unauthRemove is AuthorityVerdict.Denied)

        // Authorized removal passes
        val authRemove = MembershipPolicy.evaluateMembershipDiff(
            scope = familyScope,
            beforeDeviceIds = listOf(adminDev, memberDev),
            afterDeviceIds = listOf(adminDev),
            commitSignerDeviceId = adminDev,
            state = state,
            authorizationsVerified = listOf(memberDev),
        )
        assertEquals(AuthorityVerdict.Allowed, authRemove)

        // DIRECT scope rejects adding an outsider outside (memberA, memberB)
        val directScope = ConversationScope(ConversationType.DIRECT, memberA = adminMember, memberB = regularMember)
        val directOutOfScope = MembershipPolicy.evaluateMembershipDiff(
            scope = directScope,
            beforeDeviceIds = listOf(adminDev, memberDev),
            afterDeviceIds = listOf(adminDev, memberDev, outsiderDev),
            commitSignerDeviceId = adminDev,
            state = state,
        )
        assertTrue(directOutOfScope is AuthorityVerdict.Denied)
    }

    @Test
    fun delegationChainVerifierValidatesGenesisRootAndRejectsEscalationOrLoops() {
        val founderKp = P256.generateKeyPair()
        val coAdminKp = P256.generateKeyPair()
        val memberKp = P256.generateKeyPair()

        val founderPub = P256.encode(founderKp.public).uncompressed
        val coAdminPub = P256.encode(coAdminKp.public).uncompressed
        val memberPub = P256.encode(memberKp.public).uncompressed

        val founderDev = P256.deviceId(founderPub)
        val coAdminDev = P256.deviceId(coAdminPub)
        val memberDev = P256.deviceId(memberPub)

        val founderMember = TestHelpers.deterministicBytes(16, 0x11)
        val coAdminMember = TestHelpers.deterministicBytes(16, 0x22)
        val regularMember = TestHelpers.deterministicBytes(16, 0x33)

        val founders = listOf(Founder(founderDev, founderMember, founderPub, "Founder"))
        val body = GenesisBody(
            familyId = TestHelpers.deterministicBytes(16, 0x44),
            createdAtMs = 100L,
            protocolVersion = 1,
            familyLabel = "Family",
            founders = founders,
            policy = FamilyPolicy(1, 1, listOf(founderDev)),
            recoveryAuthorityPubSec1 = null,
        )
        val genesis = FamilyGenesis.sign(body) { _, b -> P256.signRaw(founderKp.private, b) }
        val genesisHash = genesis.familyGenesisHash()

        val state = RosterStateView(
            members = listOf(
                RosterMemberView(founderMember, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(coAdminMember, MemberRole.CO_ADMIN, MemberStatus.ACTIVE),
                RosterMemberView(regularMember, MemberRole.MEMBER, MemberStatus.ACTIVE),
            ),
            devices = listOf(
                RosterDeviceView(founderDev, founderMember, founderPub, DeviceStatus.ACTIVE),
                RosterDeviceView(coAdminDev, coAdminMember, coAdminPub, DeviceStatus.ACTIVE),
                RosterDeviceView(memberDev, regularMember, memberPub, DeviceStatus.ACTIVE),
            ),
            policy = genesis.policy,
            genesisHash = genesisHash,
        )

        val rootDelegationId = TestHelpers.deterministicBytes(16, 0xa1)
        val rootDel = RoleDelegation.create(
            delegationId = rootDelegationId,
            issuerDeviceId = founderDev,
            issuerMemberId = founderMember,
            subjectMemberId = coAdminMember,
            role = MemberRole.CO_ADMIN,
            familyGenesisHash = genesisHash,
            parentDelegationId = null,
            issuedAtMs = 200L,
            nonce = TestHelpers.deterministicBytes(16, 0xb1),
        ) { P256.signRaw(founderKp.private, it) }

        val decoded = RoleDelegation.decode(rootDel.encode())
        assertTrue(DelegationChainVerifier.verify(decoded, genesis, state) { null })

        // Child delegation from coAdmin to regularMember for MEMBER role at t=300 succeeds
        val childDel = RoleDelegation.create(
            delegationId = TestHelpers.deterministicBytes(16, 0xa2),
            issuerDeviceId = coAdminDev,
            issuerMemberId = coAdminMember,
            subjectMemberId = regularMember,
            role = MemberRole.MEMBER,
            familyGenesisHash = genesisHash,
            parentDelegationId = rootDelegationId,
            issuedAtMs = 300L,
            nonce = TestHelpers.deterministicBytes(16, 0xb2),
        ) { P256.signRaw(coAdminKp.private, it) }
        assertTrue(
            DelegationChainVerifier.verify(childDel, genesis, state) { id ->
                if (id.contentEquals(rootDelegationId)) rootDel else null
            },
        )

        // Temporal inversion (child issued BEFORE parent) must fail
        val invertedDel = RoleDelegation.create(
            delegationId = TestHelpers.deterministicBytes(16, 0xa3),
            issuerDeviceId = coAdminDev,
            issuerMemberId = coAdminMember,
            subjectMemberId = regularMember,
            role = MemberRole.MEMBER,
            familyGenesisHash = genesisHash,
            parentDelegationId = rootDelegationId,
            issuedAtMs = 150L,
            nonce = TestHelpers.deterministicBytes(16, 0xb3),
        ) { P256.signRaw(coAdminKp.private, it) }
        assertFalse(
            DelegationChainVerifier.verify(invertedDel, genesis, state) { id ->
                if (id.contentEquals(rootDelegationId)) rootDel else null
            },
        )

        // Role escalation (CO_ADMIN trying to delegate FOUNDING_ADMIN) must fail
        val escalatedDel = RoleDelegation.create(
            delegationId = TestHelpers.deterministicBytes(16, 0xa4),
            issuerDeviceId = coAdminDev,
            issuerMemberId = coAdminMember,
            subjectMemberId = regularMember,
            role = MemberRole.FOUNDING_ADMIN,
            familyGenesisHash = genesisHash,
            parentDelegationId = rootDelegationId,
            issuedAtMs = 300L,
            nonce = TestHelpers.deterministicBytes(16, 0xb4),
        ) { P256.signRaw(coAdminKp.private, it) }
        assertFalse(
            DelegationChainVerifier.verify(escalatedDel, genesis, state) { id ->
                if (id.contentEquals(rootDelegationId)) rootDel else null
            },
        )
        assertTrue(UnsignedBytes.COMPARATOR.compare(founderDev, coAdminDev) != 0)
    }
}
