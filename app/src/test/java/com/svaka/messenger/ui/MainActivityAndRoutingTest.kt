package com.svaka.messenger.ui

import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import com.svaka.messenger.MainActivity
import com.svaka.messenger.SvakaApp
import com.svaka.messenger.notify.SvakaNotificationFactory
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.testutil.TestHelpers
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MainActivityAndRoutingTest {
    @get:Rule
    val composeRule = createEmptyComposeRule()

    @After
    fun tearDown() {
        (RuntimeEnvironment.getApplication() as SvakaApp).replaceServicesForTesting(null)
    }

    @Test
    fun freshLaunchReachesOnboardingAndNavigatesToBackupAndAdminRecovery() {
        val app = RuntimeEnvironment.getApplication() as SvakaApp
        val services = TestHelpers.makeTestAppServices(
            context = app,
            initialMode = LockMode.STANDARD,
            familyInitialized = false,
        )
        app.replaceServicesForTesting(services)

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Create family").assertIsDisplayed()
        composeRule.onNodeWithText("Scan invite").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Restore backup").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Admin recovery").performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithText("Restore backup").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Backup & restore").assertIsDisplayed()

        composeRule.onNodeWithContentDescription("Back").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Admin recovery").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Verify Family Recovery Kit & start succession", substring = true).assertIsDisplayed()

        controller.pause().stop().destroy()
    }

    @Test
    fun onNewIntentIsGatedWhileLockedAndDeliversNotificationRouteAfterUnlock() {
        val app = RuntimeEnvironment.getApplication() as SvakaApp
        val db = TestHelpers.createInMemoryDb(app)
        var nowMs = 1_000L
        val services = TestHelpers.makeTestAppServices(
            context = app,
            db = db,
            initialMode = LockMode.STRICT,
            familyInitialized = true,
            monotonicClockMs = { nowMs },
        )
        app.replaceServicesForTesting(services)

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("SVAKA locked").assertIsDisplayed()

        // Notification intent while STRICT_LOCKED must stay gated on UnlockScreen
        val alertIntent = Intent(app, MainActivity::class.java).apply {
            putExtra(SvakaNotificationFactory.EXTRA_ROUTE, "security_center")
            putExtra("requiresLockCheck", true)
        }
        controller.newIntent(alertIntent)
        composeRule.waitForIdle()
        composeRule.onNodeWithText("SVAKA locked").assertIsDisplayed()

        // Unlock -> navigates to Chats and consumes the queued external route to Security Center
        services.lockController.unlockSucceeded(UnlockScope.FULL)
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Security Center").assertIsDisplayed()

        // Foreground user activity refreshes auto-lock deadline; idle past 120s locks back to STRICT_LOCKED
        controller.get().onUserInteraction()
        nowMs += 120_000L
        services.lockController.tick()
        composeRule.waitForIdle()
        assertEquals(AppLockState.STRICT_LOCKED, services.lockController.state.value)
        composeRule.onNodeWithText("SVAKA locked").assertIsDisplayed()

        controller.pause().stop().destroy()
        db.close()
    }

    @Test
    fun settingsThemeTogglesAndOfflineUsbSyncNavigationWorkInMainActivity() {
        val app = RuntimeEnvironment.getApplication() as SvakaApp
        val db = TestHelpers.createInMemoryDb(app)
        val services = TestHelpers.makeTestAppServices(
            context = app,
            db = db,
            initialMode = LockMode.STANDARD,
            familyInitialized = true,
        )
        services.lockController.unlockSucceeded(UnlockScope.FULL)
        app.replaceServicesForTesting(services)

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        composeRule.waitForIdle()

        composeRule.onNodeWithContentDescription("More options").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Settings").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("OLED black: OFF").performClick()
        composeRule.onNodeWithText("Amber accent: OFF").performClick()
        composeRule.waitForIdle()
        assertTrue(services.settingsVm().uiState.value.oledBlack)
        assertTrue(services.settingsVm().uiState.value.amberAccent)
        composeRule.onNodeWithText("OLED black: ON").assertIsDisplayed()
        composeRule.onNodeWithText("Amber accent: ON").assertIsDisplayed()

        composeRule.onNodeWithText("Offline sync (USB)").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Export offline bundle").assertIsDisplayed()

        controller.pause().stop().destroy()
        db.close()
    }
}
