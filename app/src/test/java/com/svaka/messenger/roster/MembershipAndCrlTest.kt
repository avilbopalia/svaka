package com.svaka.messenger.roster

import com.svaka.messenger.security.attestation.CrlCache
import com.svaka.messenger.security.attestation.CrlStatus
import com.svaka.messenger.security.attestation.TrustAnchorStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class MembershipAndCrlTest {
    private class Party(val name: String) {
        val kp = com.svaka.messenger.crypto.P256.generateKeyPair()
        val pub = com.svaka.messenger.crypto.P256.encode(kp.public).uncompressed
        val deviceId = com.svaka.messenger.crypto.P256.deviceId(pub)
        val memberId = MessageDigest.getInstance("SHA-256").digest(name.toByteArray()).copyOf(16)
    }

    @Test
    fun membership_diff_family_direct_and_self_sync_rules() {
        val a = Party("Alice")
        val b = Party("Bob")
        val c = Party("Cara")
        val members = listOf(
            RosterMemberView(a.memberId, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
            RosterMemberView(b.memberId, MemberRole.MEMBER, MemberStatus.ACTIVE),
            RosterMemberView(c.memberId, MemberRole.MEMBER, MemberStatus.ACTIVE),
        )
        val devices = listOf(
            RosterDeviceView(a.deviceId, a.memberId, a.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(b.deviceId, b.memberId, b.pub, DeviceStatus.ACTIVE),
            RosterDeviceView(c.deviceId, c.memberId, c.pub, DeviceStatus.ACTIVE),
        )
        val state = RosterStateView(members, devices, FamilyPolicy(1, 1, listOf(a.deviceId)), ByteArray(32) { 1 })

        // FAMILY admin commit adding B is allowed.
        assertEquals(
            AuthorityVerdict.Allowed,
            MembershipPolicy.evaluateMembershipDiff(
                ConversationScope(ConversationType.FAMILY), listOf(a.deviceId), listOf(a.deviceId, b.deviceId), a.deviceId, state,
            ),
        )
        // FAMILY non-admin commit adding C (other member) rejected.
        assertTrue(
            MembershipPolicy.evaluateMembershipDiff(
                ConversationScope(ConversationType.FAMILY), listOf(b.deviceId), listOf(b.deviceId, c.deviceId), b.deviceId, state,
            ) is AuthorityVerdict.Denied,
        )
        // Removal without authorization rejected; removal with verified auth allowed.
        assertTrue(
            MembershipPolicy.evaluateMembershipDiff(
                ConversationScope(ConversationType.FAMILY), listOf(a.deviceId, b.deviceId), listOf(a.deviceId), a.deviceId, state,
            ) is AuthorityVerdict.Denied,
        )
        assertEquals(
            AuthorityVerdict.Allowed,
            MembershipPolicy.evaluateMembershipDiff(
                ConversationScope(ConversationType.FAMILY), listOf(a.deviceId, b.deviceId), listOf(a.deviceId), a.deviceId, state,
                authorizationsVerified = listOf(b.deviceId),
            ),
        )

        // DIRECT(A,B): C can never be in tree; removal of own device by B's owner device works in DIRECT.
        val directScope = ConversationScope(ConversationType.DIRECT, memberA = a.memberId, memberB = b.memberId)
        assertTrue(
            MembershipPolicy.evaluateMembershipDiff(
                directScope, listOf(a.deviceId), listOf(a.deviceId, c.deviceId), a.deviceId, state,
            ) is AuthorityVerdict.Denied,
        )
        assertEquals(
            AuthorityVerdict.Allowed,
            MembershipPolicy.evaluateMembershipDiff(
                directScope, listOf(a.deviceId, b.deviceId), listOf(a.deviceId), b.deviceId, state,
            ),
        )

        // SELF_SYNC(A): B's device not allowed, even if added by A.
        val selfScope = ConversationScope(ConversationType.SELF_SYNC, selfSyncOwnerMemberId = a.memberId)
        assertTrue(
            MembershipPolicy.evaluateMembershipDiff(
                selfScope, listOf(a.deviceId), listOf(a.deviceId, b.deviceId), a.deviceId, state,
            ) is AuthorityVerdict.Denied,
        )
    }

    private fun leafCertificate(): X509Certificate {
        val stream = javaClass.classLoader!!.getResourceAsStream("attestation/leaf_tee.der")!!
        return CertificateFactory.getInstance("X.509").generateCertificate(stream) as X509Certificate
    }

    private fun rootBytes(name: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("attestation/$name")!!.use { it.readBytes() }

    @Test
    fun crl_cache_status_staleness_and_canonical_persistence() {
        val leaf = leafCertificate()
        val now = 1_700_000_000_000L
        val cache = CrlCache(staleThresholdMs = 7L * 24 * 3600 * 1000)
        // No snapshot -> honest UNAVAILABLE, never fake GOOD.
        assertEquals(CrlStatus.UNAVAILABLE, cache.status(leaf, now).status)

        cache.recordSnapshot(mapOf(leaf.serialNumber to false), cachedAtMs = now - 3_600_000, nextUpdateMs = now + 86_400_000)
        assertEquals(CrlStatus.GOOD, cache.status(leaf, now).status)
        assertTrue(CrlCache.shouldRefresh(cache, now) == false)

        // Snapshot persistence roundtrip.
        val snapshot = cache.encodeSnapshot()
        val restored = CrlCache(staleThresholdMs = 7L * 24 * 3600 * 1000)
        restored.restoreSnapshot(snapshot)
        assertEquals(CrlStatus.GOOD, restored.status(leaf, now).status)
        assertTrue(snapshot.contentEquals(restored.encodeSnapshot()))

        // Mark leaf serial revoked -> REVOKED reported even when cached snapshot is stale.
        cache.recordSnapshot(mapOf(leaf.serialNumber to true), cachedAtMs = now - 10L * 24 * 3600 * 1000)
        assertEquals(CrlStatus.REVOKED, cache.status(leaf, now).status)
        assertEquals(CrlStatus.STALE, cache.statusForSerial(BigInteger("1234567"), now).status)

        // Different non-revoked serial in old snapshot -> STALE.
        assertEquals(CrlStatus.STALE, cache.statusForSerial(BigInteger("987654321"), now).status)

        // Past nextUpdate triggers stale.
        val cache2 = CrlCache()
        cache2.recordSnapshot(mapOf(leaf.serialNumber to false), cachedAtMs = now - 1000, nextUpdateMs = now - 10)
        assertEquals(CrlStatus.STALE, cache2.status(leaf, now).status)

        // Trust anchor store validates certs and fails closed on empty.
        assertEquals(1, TrustAnchorStore.fromDer(listOf(rootBytes("root1.der"))).size)
        try {
            TrustAnchorStore.fromDer(emptyList())
            fail("empty trust roots accepted")
        } catch (_: Exception) {
        }
    }
}
