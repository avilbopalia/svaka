package com.svaka.messenger.security.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LockControllerTest {
    private class FakeEffects : LockSideEffects {
        val calls = mutableListOf<String>()

        override fun wipeRamKeysAndCloseViewers() {
            calls += "wipe"
        }

        override fun closeDatabaseAndRustCaches() {
            calls += "closeDb"
        }

        override fun openDatabaseAndImportStaging() {
            calls += "openDb+import"
        }

        override fun persistModeAndSchedule(mode: LockMode, state: AppLockState) {
            calls += "persist:$mode:$state"
        }
    }

    private var now = 1_000_000L
    private val effects = FakeEffects()

    private fun controller(mode: LockMode = LockMode.STANDARD, timeout: Long = 60_000, lockOnBg: Boolean = false) =
        LockController(mode, timeout, lockOnBg, { now }, effects)

    @Test
    fun standard_mode_unlock_and_monotonic_auto_lock() {
        val c = controller()
        assertEquals(AppLockState.VAULT_LOCKED, c.state.value)
        c.unlockSucceeded(UnlockScope.FULL)
        assertEquals(AppLockState.FULLY_UNLOCKED, c.state.value)
        assertEquals(60_000L, c.remainingAutoLockMs())
        // Advancing wall-clock-like monotonic time by 59,999 ms does not lock.
        now += 59_999
        c.tick()
        assertEquals(AppLockState.FULLY_UNLOCKED, c.state.value)
        now += 1
        c.tick()
        assertEquals(AppLockState.VAULT_LOCKED, c.state.value)
        // Standard lock wipes RAM keys but never closes the database.
        assertTrue(effects.calls.contains("wipe"))
        assertFalse(effects.calls.contains("closeDb"))
        // Vault-only unlock does not arm auto-lock for the whole app (vault stays locked).
        c.unlockSucceeded(UnlockScope.VAULT_ONLY)
        assertEquals(AppLockState.VAULT_LOCKED, c.state.value)
        assertEquals(0L, c.remainingAutoLockMs())
    }

    @Test
    fun user_activity_extends_deadline_and_background_timeout_is_checked_on_resume() {
        val c = controller(timeout = 30_000)
        c.unlockSucceeded(UnlockScope.FULL)
        now += 20_000
        c.onUserActivity()
        now += 25_000
        c.tick()
        assertEquals(AppLockState.FULLY_UNLOCKED, c.state.value)
        c.onAppBackgrounded()
        now += 30_000
        // Foreground render is blocked until deadline check runs.
        c.onAppForegrounded()
        assertEquals(AppLockState.VAULT_LOCKED, c.state.value)
    }

    @Test
    fun lock_on_background_locks_immediately_when_enabled() {
        val c = controller(lockOnBg = true)
        c.unlockSucceeded(UnlockScope.FULL)
        c.onAppBackgrounded()
        assertEquals(AppLockState.VAULT_LOCKED, c.state.value)
        assertTrue(c.snapshot().backgrounded)
        c.onAppForegrounded()
        assertFalse(c.snapshot().backgrounded)
    }

    @Test
    fun strict_mode_closes_db_on_lock_and_opens_plus_imports_before_unlock_state() {
        val c = controller(mode = LockMode.STRICT)
        assertEquals(AppLockState.STRICT_LOCKED, c.state.value)
        c.unlockSucceeded(UnlockScope.FULL)
        assertEquals(AppLockState.FULLY_UNLOCKED, c.state.value)
        assertTrue(effects.calls.contains("openDb+import"))
        now += 60_000
        c.tick()
        assertEquals(AppLockState.STRICT_LOCKED, c.state.value)
        assertTrue(effects.calls.contains("closeDb"))
        // Wipe happens before DB close.
        assertTrue(effects.calls.indexOf("wipe") < effects.calls.indexOf("closeDb"))
        // Locked callbacks do not trigger a DB open in standard vault lock.
        val c2 = controller()
        c2.unlockSucceeded(UnlockScope.FULL)
        val before = effects.calls.size
        c2.lockNow()
        assertEquals(before + 2, effects.calls.size)
    }

    @Test
    fun panic_lock_is_synchronous_and_switches_standard_locked_to_strict_locked_on_mode_change() {
        val c = controller()
        c.unlockSucceeded(UnlockScope.FULL)
        now = 42
        c.panicLock()
        assertEquals(42L, c.lastPanicAt)
        assertEquals(AppLockState.VAULT_LOCKED, c.state.value)
        // Switching mode while Standard-locked closes the DB and moves to STRICT_LOCKED.
        c.setMode(LockMode.STRICT)
        assertEquals(LockMode.STRICT, c.currentMode)
        assertEquals(AppLockState.STRICT_LOCKED, c.state.value)
        assertTrue(effects.calls.contains("closeDb"))
        assertEquals("persist:STRICT:STRICT_LOCKED", effects.calls.last())
    }

    @Test
    fun switching_to_strict_while_unlocked_locks_and_closes_db() {
        val c = controller()
        c.unlockSucceeded(UnlockScope.FULL)
        c.setMode(LockMode.STRICT)
        assertEquals(AppLockState.STRICT_LOCKED, c.state.value)
        assertTrue(effects.calls.contains("closeDb"))
    }

    @Test
    fun key_invalidation_wipes_and_locks_without_opening_db() {
        val c = controller(mode = LockMode.STRICT)
        c.unlockSucceeded(UnlockScope.FULL)
        effects.calls.clear()
        c.onVaultKeyInvalidated()
        assertEquals(AppLockState.STRICT_LOCKED, c.state.value)
        assertEquals(listOf("wipe", "closeDb", "persist:STRICT:STRICT_LOCKED"), effects.calls)
    }

    @Test
    fun timeout_validation_and_remaining_never_negative() {
        assertTrue(LockTimeouts.isValid(30_000))
        assertFalse(LockTimeouts.isValid(5_000))
        assertFalse(LockTimeouts.isValid(LockTimeouts.MAX_CUSTOM_MS + 1))
        assertThrows(IllegalArgumentException::class.java) { controller(timeout = 1_000) }
        val c = controller()
        c.unlockSucceeded(UnlockScope.FULL)
        now += 999_999
        assertEquals(0L, c.remainingAutoLockMs())
        c.tick()
        assertEquals(AppLockState.VAULT_LOCKED, c.state.value)
    }
}
