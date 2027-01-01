package com.svaka.messenger.ui.viewmodel

import android.content.Context
import com.svaka.messenger.notify.NotificationPrivacyLevel
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.testutil.FakeLockSideEffects
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SettingsAndLockPersistenceTest {
    @Test
    fun settingsChangesPersistToSharedPreferencesAndSynchronizeLockController() {
        val app = RuntimeEnvironment.getApplication()
        val prefs = app.getSharedPreferences("test_svaka_settings", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()

        var nowMs = 5_000L
        val effects = FakeLockSideEffects()
        val lc = LockController(
            initialMode = LockMode.STANDARD,
            autoLockTimeoutMs = 120_000L,
            lockOnBackground = true,
            monotonicClockMs = { nowMs },
            effects = effects,
        )

        var persistCount = 0
        val vm = SettingsViewModel(
            initialLockMode = lc.modeState.value,
            persist = { state ->
                persistCount++
                prefs.edit()
                    .putString("lockMode", state.lockMode.name)
                    .putLong("autoLockTimeoutMs", state.autoLockTimeoutMs)
                    .putBoolean("lockOnBackground", state.lockOnBackground)
                    .putBoolean("oledBlack", state.oledBlack)
                    .putBoolean("amberAccent", state.amberAccent)
                    .putString("ntfyDistributorUrl", state.ntfyDistributorUrl)
                    .apply()
                lc.setAutoLockTimeout(state.autoLockTimeoutMs)
                lc.setLockOnBackground(state.lockOnBackground)
                lc.setMode(state.lockMode)
            },
        )

        // Biometric required for security settings
        assertFalse(vm.setLockMode(LockMode.STRICT, biometricOk = false))
        assertEquals(LockMode.STANDARD, vm.uiState.value.lockMode)

        // Non-https ntfy URL rejected
        assertFalse(vm.setNtfyUrl("http://insecure.example", biometricOk = true))
        assertTrue(vm.uiState.value.message!!.contains("https://"))

        // Valid security updates persist and apply to LockController immediately
        assertTrue(vm.setAutoLockTimeout(30_000L, biometricOk = true))
        assertTrue(vm.setLockOnBackground(false, biometricOk = true))
        assertTrue(vm.setLockMode(LockMode.STRICT, biometricOk = true))
        assertTrue(vm.setNtfyUrl("https://ntfy.example.org", biometricOk = true))
        vm.setOledBlack(true)
        vm.setAmberAccent(true)

        assertEquals("STRICT", prefs.getString("lockMode", null))
        assertEquals(30_000L, prefs.getLong("autoLockTimeoutMs", 0L))
        assertFalse(prefs.getBoolean("lockOnBackground", true))
        assertTrue(prefs.getBoolean("oledBlack", false))
        assertTrue(prefs.getBoolean("amberAccent", false))
        assertEquals("https://ntfy.example.org", prefs.getString("ntfyDistributorUrl", null))
        assertEquals(LockMode.STRICT, lc.currentMode)

        // Unlock and verify foreground onUserActivity() + tick() enforces the persisted 30_000L timeout
        lc.unlockSucceeded(UnlockScope.FULL)
        assertEquals(AppLockState.FULLY_UNLOCKED, lc.state.value)
        lc.onUserActivity()
        nowMs += 29_999L
        lc.tick()
        assertEquals(AppLockState.FULLY_UNLOCKED, lc.state.value)
        nowMs += 1L
        lc.tick()
        assertEquals(AppLockState.STRICT_LOCKED, lc.state.value)

        // applyRemote updates state without invoking persist (prevents self-sync loops)
        val beforeRemote = persistCount
        assertTrue(vm.applyRemote("notificationPrivacy", NotificationPrivacyLevel.GENERIC_ONLY.name))
        assertEquals(NotificationPrivacyLevel.GENERIC_ONLY, vm.uiState.value.notificationPrivacy)
        assertEquals(beforeRemote, persistCount)
    }
}
