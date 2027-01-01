package com.svaka.messenger.security

import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockReason
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.testutil.FakeLockSideEffects
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LockControllerTest {
    @Test
    fun strictAndStandardModesEnforceWipeOrderAutoLockAndInvalidation() {
        var nowMs = 1_000L
        val effects = FakeLockSideEffects()
        val lc = LockController(
            initialMode = LockMode.STRICT,
            autoLockTimeoutMs = 30_000L,
            lockOnBackground = true,
            monotonicClockMs = { nowMs },
            effects = effects,
        )
        assertEquals(AppLockState.STRICT_LOCKED, lc.state.value)

        // Unlock -> opens DB + imports staging first
        lc.unlockSucceeded(UnlockScope.FULL)
        assertEquals(AppLockState.FULLY_UNLOCKED, lc.state.value)
        assertTrue(effects.calls.contains("openDb"))

        // Auto-lock advances monotonically: activity resets deadline, tick before deadline stays unlocked
        nowMs += 20_000L
        lc.tick()
        assertEquals(AppLockState.FULLY_UNLOCKED, lc.state.value)
        lc.onUserActivity()
        nowMs += 25_000L
        lc.tick()
        assertEquals(AppLockState.FULLY_UNLOCKED, lc.state.value)
        nowMs += 5_000L
        lc.tick()
        assertEquals(AppLockState.STRICT_LOCKED, lc.state.value)
        assertEquals(LockReason.AUTO_LOCK, lc.lastLockReason)

        val wipeIdx = effects.calls.lastIndexOf("wipeRam")
        val closeDbIdx = effects.calls.lastIndexOf("closeDb")
        val persistIdx = effects.calls.lastIndexOf("persist:STRICT:STRICT_LOCKED")
        assertTrue(wipeIdx in 0 until closeDbIdx)
        assertTrue(closeDbIdx < persistIdx)

        // Switch to Standard mode -> unlock -> background lock -> key invalidated
        lc.setMode(LockMode.STANDARD)
        lc.unlockSucceeded(UnlockScope.FULL)
        assertEquals(AppLockState.FULLY_UNLOCKED, lc.state.value)
        lc.onAppBackgrounded()
        assertEquals(AppLockState.VAULT_LOCKED, lc.state.value)
        assertEquals(LockReason.BACKGROUND, lc.lastLockReason)

        lc.unlockSucceeded(UnlockScope.FULL)
        lc.onVaultKeyInvalidated()
        assertEquals(AppLockState.VAULT_LOCKED, lc.state.value)
        assertEquals(LockReason.KEY_INVALIDATED, lc.lastLockReason)

        // Switching to Strict while VAULT_LOCKED immediately closes DB and upgrades to STRICT_LOCKED
        lc.setMode(LockMode.STRICT)
        assertEquals(AppLockState.STRICT_LOCKED, lc.state.value)

        // Panic lock records monotonic timestamp
        lc.unlockSucceeded(UnlockScope.FULL)
        nowMs = 99_999L
        lc.panicLock()
        assertEquals(AppLockState.STRICT_LOCKED, lc.state.value)
        assertEquals(LockReason.PANIC, lc.lastLockReason)
        assertEquals(99_999L, lc.lastPanicAt)
    }
}
