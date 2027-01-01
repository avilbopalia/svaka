package com.svaka.messenger.roster

import com.svaka.messenger.crypto.P256
import com.svaka.messenger.testutil.TestHelpers
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SafetyNumbersTest {
    @Test
    fun safetyNumberIsDeterministicAcrossKeyOrderingAndChangesWhenDeviceAdded() {
        val memberId = TestHelpers.deterministicBytes(16, 0x2a)
        val pub1 = P256.encode(P256.generateKeyPair().public).uncompressed
        val pub2 = P256.encode(P256.generateKeyPair().public).uncompressed
        val pub3 = P256.encode(P256.generateKeyPair().public).uncompressed

        val numA = SafetyNumbers.memberSafetyNumber(memberId, listOf(pub1, pub2))
        val numB = SafetyNumbers.memberSafetyNumber(memberId, listOf(pub2, pub1))
        assertArrayEquals(numA, numB)

        val numWithThird = SafetyNumbers.memberSafetyNumber(memberId, listOf(pub1, pub2, pub3))
        assertFalse(numA.contentEquals(numWithThird))

        val formatted = SafetyNumbers.formatSafetyNumber(numA)
        assertEquals(8, formatted.split(" ").size)

        val qr = SafetyNumbers.toSafetyQrPayload(memberId, numA)
        val parsed = SafetyNumbers.parseSafetyQrPayload(qr)
        assertNotNull(parsed)
        assertArrayEquals(memberId, parsed!!.first)
        assertArrayEquals(numA, parsed.second)
        assertNull(SafetyNumbers.parseSafetyQrPayload("INVALID:foo:bar"))
    }

    @Test
    fun safetyBannerPolicyTransitionsUnverifiedVerifiedAndKeyChanged() {
        val memberId = TestHelpers.deterministicBytes(16, 0x3b)
        val pub1 = P256.encode(P256.generateKeyPair().public).uncompressed
        val pub2 = P256.encode(P256.generateKeyPair().public).uncompressed

        assertEquals(
            SafetyBannerState.UNVERIFIED_NEW_KEYS,
            SafetyBannerPolicy.evaluate(memberId, listOf(pub1), emptyList()),
        )

        val entity = SafetyBannerPolicy.markVerified(memberId, listOf(pub1), 1_000L)
        assertEquals(
            SafetyBannerState.VERIFIED,
            SafetyBannerPolicy.evaluate(memberId, listOf(pub1), listOf(entity.pubkeysSetHash)),
        )
        assertFalse(SafetyBannerPolicy.shouldShowBanner(SafetyBannerState.VERIFIED))

        val changed = SafetyBannerPolicy.evaluate(memberId, listOf(pub1, pub2), listOf(entity.pubkeysSetHash))
        assertEquals(SafetyBannerState.KEY_CHANGED, changed)
        assertTrue(SafetyBannerPolicy.shouldShowBanner(changed))
    }
}
