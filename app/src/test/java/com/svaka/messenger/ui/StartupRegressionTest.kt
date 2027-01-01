package com.svaka.messenger.ui

import android.view.WindowManager
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import com.svaka.messenger.MainActivity
import com.svaka.messenger.SvakaApp
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Regression test for the fresh-install startup crash: launching with the *real*
 * `AppServices.get()` composition root must render onboarding without touching the
 * native MLS bridge or requiring a hardware key to exist yet.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class StartupRegressionTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Before
    fun setUp() {
        SvakaApp.servicesOverride = null
    }

    @After
    fun tearDown() {
        SvakaApp.servicesOverride = null
    }

    @Test
    fun fresh_install_real_app_services_launches_to_onboarding_without_native_client() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        composeRule.waitForIdle()
        assertFalse(activity.isFinishing)
        composeRule.onNodeWithText("Create family").assertIsDisplayed()
        composeRule.onNodeWithText("Scan invite").assertIsDisplayed()
        assertTrue(activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        controller.pause().stop().destroy()
    }
}
