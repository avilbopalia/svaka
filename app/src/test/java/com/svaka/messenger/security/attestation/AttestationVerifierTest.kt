package com.svaka.messenger.security.attestation

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class AttestationVerifierTest {
    private val nowMs = 1_800_000_000_000L

    private fun resource(name: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("attestation/$name")!!.use { it.readBytes() }

    private val root1 = resource("root1.der")
    private val root2 = resource("root2.der")
    private val leafTee = resource("leaf_tee.der")
    private val leafStrongBox = resource("leaf_strongbox.der")
    private val leafSoftware = resource("leaf_software.der")
    private val leafUnverified = resource("leaf_unverified_boot.der")
    private val leafUnlocked = resource("leaf_unlocked.der")
    private val leafRoot2 = resource("leaf_root2.der")
    private val challenge = resource("challenge.hex").decodeToString().trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun policy(
        roots: List<ByteArray> = listOf(root1),
        allowTee: Boolean = true,
        requireStrongBox: Boolean = false,
        allowUnverifiedBoot: Boolean = false,
        blockStale: Boolean = false,
    ) = AttestationPolicy(
        trustedRootsDer = roots,
        allowTee = allowTee,
        requireStrongBox = requireStrongBox,
        allowVerifiedBootStates = if (allowUnverifiedBoot) {
            setOf(VerifiedBootState.VERIFIED, VerifiedBootState.UNVERIFIED)
        } else {
            setOf(VerifiedBootState.VERIFIED)
        },
        blockOnStaleCrl = blockStale,
    )

    private fun verifier(crl: CrlStatus = CrlStatus.GOOD, cachedAtMs: Long? = nowMs - 3_600_000L) =
        AttestationVerifier(crlProvider = CrlStatusProvider { _, _ -> CrlReport(crl, cachedAtMs) })

    private fun assertFailure(code: AttestationFailureCode, block: () -> Unit) {
        val e = assertThrows(AttestationException::class.java) { block() }
        assertEquals(code, e.failure)
    }

    @Test
    fun challenge_derivation_matches_independent_vector() {
        val inviteId = ByteArray(16) { (it + 1).toByte() }
        val joinNonce = ByteArray(32) { (0x80 + it).toByte() }
        val derived = AttestationChallenge.derive(inviteId, joinNonce)
        assertTrue(MessageDigest.isEqual(challenge, derived))
        assertThrows(IllegalArgumentException::class.java) { AttestationChallenge.derive(ByteArray(0), joinNonce) }
        assertThrows(IllegalArgumentException::class.java) { AttestationChallenge.derive(inviteId, ByteArray(65)) }
    }

    @Test
    fun tee_and_strongbox_attestations_verify_and_expose_metadata() {
        val result = verifier().verify(listOf(leafTee, root1), challenge, nowMs, policy())
        assertEquals(AttestationSecurityLevel.TEE, result.securityLevel)
        assertEquals(VerifiedBootState.VERIFIED, result.bootState)
        assertTrue(result.deviceLocked)
        assertEquals(CrlStatus.GOOD, result.crlStatus)
        assertTrue(result.warnings.isEmpty())
        assertEquals(32, result.leafPublicKeySha256.size)
        val kd = result.keyDescription
        assertEquals(3, kd.attestationVersion)
        assertEquals(4, kd.keymasterVersion)
        assertTrue(kd.attestationChallenge.contentEquals(challenge))
        assertEquals(256, kd.teeEnforced.keySize)
        assertEquals(15, kd.teeEnforced.osVersion)
        assertEquals(202601, kd.teeEnforced.osPatchLevel)
        assertEquals(0, kd.teeEnforced.origin)
        assertNotNull(kd.teeEnforced.rootOfTrust)
        assertTrue(kd.teeEnforced.rootOfTrust!!.verifiedBootHash!!.contentEquals(ByteArray(32) { 0x22 }))
        assertTrue(kd.teeEnforced.rootOfTrust!!.verifiedBootKey.contentEquals(ByteArray(32) { 0x11 }))
        assertEquals(setOf(1, 2, 3, 5, 10, 702, 704, 705, 706), kd.teeEnforced.allTags)
        assertTrue(kd.softwareEnforced.noAuthRequired == true)

        val sb = verifier().verify(
            listOf(leafStrongBox, root1),
            challenge,
            nowMs,
            policy(requireStrongBox = true, allowTee = false),
        )
        assertEquals(AttestationSecurityLevel.STRONGBOX, sb.securityLevel)

        // StrongBox leaf also passes default policy; TEE leaf fails StrongBox-required policy.
        assertFailure(AttestationFailureCode.STRONGBOX_REQUIRED) {
            verifier().verify(listOf(leafTee, root1), challenge, nowMs, policy(requireStrongBox = true))
        }
        assertFailure(AttestationFailureCode.SOFTWARE_KEY_BLOCKED) {
            verifier().verify(listOf(leafTee, root1), challenge, nowMs, policy(allowTee = false))
        }
    }

    @Test
    fun software_level_unverified_boot_and_unlocked_device_are_rejected_or_warned_by_policy() {
        assertFailure(AttestationFailureCode.SOFTWARE_KEY_BLOCKED) {
            verifier().verify(listOf(leafSoftware, root1), challenge, nowMs, policy())
        }
        assertFailure(AttestationFailureCode.BOOT_STATE_BLOCKED) {
            verifier().verify(listOf(leafUnverified, root1), challenge, nowMs, policy())
        }
        val warned = verifier().verify(
            listOf(leafUnverified, root1),
            challenge,
            nowMs,
            policy(allowUnverifiedBoot = true),
        )
        assertEquals(VerifiedBootState.UNVERIFIED, warned.bootState)
        assertTrue(warned.warnings.any { it.contains("Unverified") })
        assertFalse(warned.warnings.any { it.contains("Verified:") })
        assertFailure(AttestationFailureCode.DEVICE_UNLOCKED_BLOCKED) {
            verifier().verify(listOf(leafUnlocked, root1), challenge, nowMs, policy())
        }
        val relaxed = AttestationPolicy(
            trustedRootsDer = listOf(root1),
            requireDeviceLocked = false,
        )
        val unlockedAllowed = verifier().verify(listOf(leafUnlocked, root1), challenge, nowMs, relaxed)
        assertFalse(unlockedAllowed.deviceLocked)
    }

    @Test
    fun wrong_challenge_wrong_root_wrong_signer_expired_and_absent_anchors_fail() {
        val wrongChallenge = challenge.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFailure(AttestationFailureCode.CHALLENGE_MISMATCH) {
            verifier().verify(listOf(leafTee, root1), wrongChallenge, nowMs, policy())
        }
        assertFailure(AttestationFailureCode.CHAIN_UNTRUSTED) {
            verifier().verify(listOf(leafRoot2, root2), challenge, nowMs, policy())
        }
        assertFailure(AttestationFailureCode.CHAIN_UNTRUSTED) {
            verifier().verify(listOf(leafTee, root1), challenge, nowMs, policy(roots = emptyList()))
        }
        assertFailure(AttestationFailureCode.CHAIN_SIGNATURE_INVALID) {
            verifier().verify(listOf(leafTee, root2), challenge, nowMs, policy())
        }
        assertFailure(AttestationFailureCode.LEAF_EXPIRED) {
            verifier().verify(listOf(leafTee, root1), challenge, 4_000_000_000_000L, policy())
        }
        assertFailure(AttestationFailureCode.LEAF_NOT_YET_VALID) {
            verifier().verify(listOf(leafTee, root1), challenge, 1_000_000_000_000L, policy())
        }
        assertFailure(AttestationFailureCode.CHAIN_UNTRUSTED) {
            verifier().verify(listOf(leafTee), challenge, nowMs, policy())
        }
        assertFailure(AttestationFailureCode.MALFORMED) {
            verifier().verify(listOf(ByteArray(10), root1), challenge, nowMs, policy())
        }
    }

    @Test
    fun crl_revoked_stale_and_unavailable_handling_is_honest() {
        assertFailure(AttestationFailureCode.CRL_REVOKED) {
            verifier(CrlStatus.REVOKED).verify(listOf(leafTee, root1), challenge, nowMs, policy())
        }
        val staleWarn = verifier(CrlStatus.STALE, nowMs - 9L * 3_600_000L)
            .verify(listOf(leafTee, root1), challenge, nowMs, policy(blockStale = false))
        assertEquals(CrlStatus.STALE, staleWarn.crlStatus)
        assertEquals(9L, staleWarn.crlAgeHours)
        assertTrue(staleWarn.warnings.any { it.contains("CRL_STALE") })
        assertFailure(AttestationFailureCode.CRL_STALE_BLOCKED) {
            verifier(CrlStatus.STALE).verify(listOf(leafTee, root1), challenge, nowMs, policy(blockStale = true))
        }
        val unavailable = AttestationVerifier().verify(
            listOf(leafTee, root1),
            challenge,
            nowMs,
            policy(blockStale = false),
        )
        assertEquals(CrlStatus.UNAVAILABLE, unavailable.crlStatus)
        assertTrue(unavailable.warnings.any { it.contains("CRL_UNAVAILABLE") })
        assertFailure(AttestationFailureCode.CRL_STALE_BLOCKED) {
            AttestationVerifier().verify(listOf(leafTee, root1), challenge, nowMs, policy(blockStale = true))
        }
    }
}
