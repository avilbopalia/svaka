@file:OptIn(ExperimentalCoroutinesApi::class)

package com.svaka.messenger.ui.viewmodel

import app.cash.turbine.test
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockReason
import com.svaka.messenger.testutil.FakeLockSideEffects
import com.svaka.messenger.testutil.MainDispatcherRule
import com.svaka.messenger.testutil.TestHelpers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class OnboardingAndUnlockViewModelTest {
    @get:Rule
    val mainRule = MainDispatcherRule()

    @Test
    fun onboardingZeroizesPassphraseOnBiometricFailureShortPassAndAfterSuccess() = runTest(mainRule.dispatcher) {
        var capturedCopy: ByteArray? = null
        val vm = OnboardingViewModel(
            createGenesis = { label, name, _, pass ->
                capturedCopy = pass
                Result.success(TestHelpers.makeSignedGenesis(familyLabel = label, displayName = name))
            },
            ioDispatcher = mainRule.dispatcher,
        )

        vm.uiState.test {
            val initial = awaitItem()
            assertNull(initial.genesisFingerprint)

            vm.updateLabel("Home")
            assertEquals("Home", awaitItem().familyLabel)
            vm.updateDisplayName("Alice")
            assertEquals("Alice", awaitItem().adminDisplayName)

            // !biometricOk must immediately zeroize passphrase without calling createGenesis
            val noBioPass = "secret-passphrase-123".toByteArray()
            vm.createAfterBiometric(biometricOk = false, passphrase = noBioPass)
            assertTrue(noBioPass.all { it == 0.toByte() })
            assertTrue(awaitItem().error!!.contains("Biometric"))

            // Short (< 12 bytes) passphrase must zeroize immediately
            val shortPass = "short11byte".toByteArray()
            vm.createAfterBiometric(biometricOk = true, passphrase = shortPass)
            assertTrue(shortPass.all { it == 0.toByte() })
            assertTrue(awaitItem().error!!.contains("12 characters"))

            // Valid biometric + passphrase creates genesis and zeroizes both caller buffer and copy
            val goodPass = "correct-horse-battery".toByteArray()
            vm.createAfterBiometric(biometricOk = true, passphrase = goodPass)
            assertTrue(goodPass.all { it == 0.toByte() })
            assertTrue(awaitItem().busy)
            advanceUntilIdle()
            val done = awaitItem()
            assertEquals(false, done.busy)
            assertNotNull(done.genesisFingerprint)
            assertNotNull(capturedCopy)
            assertTrue(capturedCopy!!.all { it == 0.toByte() })

            cancelAndIgnoreRemainingEvents()
        }
    }

    @Test
    fun unlockViewModelZeroizesPassphraseUnlocksLockControllerAndSupportsPanicLock() = runTest(mainRule.dispatcher) {
        val effects = FakeLockSideEffects()
        val lc = LockController(
            initialMode = LockMode.STRICT,
            autoLockTimeoutMs = 60_000L,
            lockOnBackground = true,
            monotonicClockMs = { 1_000L },
            effects = effects,
        )
        var capturedUnlockPass: ByteArray? = null
        val vm = UnlockViewModel(
            lockController = lc,
            biometricUnlockAction = { Result.success(Unit) },
            passphraseUnlockAction = { pass ->
                capturedUnlockPass = pass
                if (pass.contentEquals("valid-passphrase-99".toByteArray())) {
                    Result.success(Unit)
                } else {
                    Result.failure(IllegalArgumentException("bad passphrase"))
                }
            },
            ioDispatcher = mainRule.dispatcher,
        )

        vm.uiState.test {
            skipItems(1) // initial

            // Short passphrase (< 12 bytes) rejected synchronously
            vm.updatePassphrase("too-short")
            skipItems(1)
            vm.submitPassphrase()
            assertTrue(awaitItem().error!!.contains("12 characters"))

            // Wrong passphrase fails and zeroizes passCopy in finally
            vm.updatePassphrase("wrong-passphrase-123")
            skipItems(1)
            vm.submitPassphrase()
            assertTrue(awaitItem().busy)
            advanceUntilIdle()
            val errState = awaitItem()
            assertEquals(false, errState.busy)
            assertTrue(errState.error!!.contains("Wrong passphrase"))
            assertEquals(AppLockState.STRICT_LOCKED, lc.state.value)
            assertTrue(capturedUnlockPass!!.all { it == 0.toByte() })

            // Valid passphrase unlocks and clears passphraseInput
            vm.updatePassphrase("valid-passphrase-99")
            skipItems(1)
            vm.submitPassphrase()
            assertTrue(awaitItem().busy)
            advanceUntilIdle()
            val unlockedUi = awaitItem()
            assertEquals("", unlockedUi.passphraseInput)
            assertEquals(AppLockState.FULLY_UNLOCKED, lc.state.value)
            assertTrue(capturedUnlockPass!!.all { it == 0.toByte() })

            // Panic lock wipes synchronously
            vm.updatePassphrase("draft")
            skipItems(1)
            vm.panicLock()
            assertEquals("", awaitItem().passphraseInput)
            assertEquals(AppLockState.STRICT_LOCKED, lc.state.value)
            assertEquals(LockReason.PANIC, lc.lastLockReason)

            cancelAndIgnoreRemainingEvents()
        }
    }
}
