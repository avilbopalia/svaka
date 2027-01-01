@file:OptIn(ExperimentalCoroutinesApi::class)

package com.svaka.messenger.ui.viewmodel

import app.cash.turbine.test
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.testutil.MainDispatcherRule
import com.svaka.messenger.testutil.TestHelpers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class InviteViewModelTest {
    @get:Rule
    val mainRule = MainDispatcherRule()

    private fun makeInvite(issuedAt: Long): QrInvite {
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public)
        val devId = P256.deviceId(pub.uncompressed)
        val tlsPub = P256.encode(P256.generateKeyPair().public).compressed
        return QrInvite.create(
            mode = InviteMode.NEW_MEMBER,
            familyGenesisHash = TestHelpers.deterministicBytes(32, 0x01),
            inviteId = TestHelpers.deterministicBytes(16, 0x02),
            inviteSecret = TestHelpers.deterministicBytes(32, 0x03),
            targetMemberId = null,
            role = MemberRole.MEMBER,
            adminDeviceId = devId,
            adminPublicKeySec1 = pub.compressed,
            bootstrapTlsPubKeySec1 = tlsPub,
            bootstrapHostHint = "192.168.1.2",
            bootstrapPort = 4443,
            issuedAtUnixSec = issuedAt,
            expiryUnixSec = issuedAt + 300L,
        ) { P256.signRaw(kp.private, it) }
    }

    @Test
    fun monotonicCountdownAndExpiryBurnWorkDeterministicallyWithTurbine() = runTest(mainRule.dispatcher) {
        var monotonicNowMs = 10_000L
        val issuedAt = 1_700_000_000L
        val burnedStates = ArrayList<InviteState>()
        var commitShouldSucceed = true

        val vm = InviteViewModel(
            monotonicMs = { monotonicNowMs },
            burnInviteInDb = { _, next -> burnedStates += next },
            issueInviteAction = { _, _, _ -> Result.success(makeInvite(issuedAt)) },
            commitEnrollmentAction = {
                if (commitShouldSucceed) Result.success(Unit) else Result.failure(IllegalStateException("commit err"))
            },
            wallNowSec = { issuedAt + 10L },
            ioDispatcher = mainRule.dispatcher,
        )

        vm.uiState.test {
            skipItems(1) // initial

            // Without biometric, invite is refused
            vm.issueInviteAfterBiometric(biometricOk = false)
            assertTrue(awaitItem().notice!!.contains("Biometric"))

            // With biometric, QR issued at remaining=300s
            vm.issueInviteAfterBiometric(biometricOk = true)
            assertTrue(awaitItem().busy)
            advanceUntilIdle()
            val active = awaitItem()
            assertTrue(active.inviteReady)
            assertEquals(InviteState.ACTIVE, active.nonceState)
            assertEquals(300L, active.remainingSec)
            assertNotNull(active.qrContent)

            // Advance monotonic clock by 120s (even if wall clock goes backwards, monotonic drives countdown)
            monotonicNowMs += 120_000L
            vm.tickMonotonic(issuedAt - 500L)
            assertEquals(180L, awaitItem().remainingSec)

            // Advance past 300s -> timer expires and burns invite in DB
            monotonicNowMs += 180_000L
            vm.tickMonotonic(issuedAt + 300L)
            assertEquals(0L, awaitItem().remainingSec)
            advanceUntilIdle()
            val expired = awaitItem()
            assertEquals(InviteState.EXPIRED, expired.nonceState)
            assertFalse(expired.inviteReady)
            assertEquals(listOf(InviteState.EXPIRED), burnedStates)

            cancelAndIgnoreRemainingEvents()
        }

        // Second invite: failed enrollment commit after SAS match must burn nonce
        commitShouldSucceed = false
        vm.issueInviteAfterBiometric(true)
        advanceUntilIdle()
        vm.setSasWords(listOf("alpha", "bravo", "charlie", "delta", "echo", "foxtrot"))
        vm.confirmSasMatch()
        advanceUntilIdle()
        assertEquals(InviteState.BURNED, vm.uiState.value.nonceState)
        assertFalse(vm.uiState.value.inviteReady)
        assertNull(vm.uiState.value.qrContent.takeIf { vm.uiState.value.nonceState == InviteState.EXPIRED })
        assertTrue(burnedStates.contains(InviteState.BURNED))
    }
}
