package com.svaka.messenger

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Real-device/emulator startup smoke test: fresh install must reach onboarding
 * without crashing in the composition root (regression for the lazy-MLS-client fix).
 * Run via `scripts/run_device_tests.py` locally or the `device-smoke` CI job.
 */
@RunWith(AndroidJUnit4::class)
class MainActivityLaunchInstrumentedTest {
    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun freshInstallLaunchesToOnboarding() {
        composeRule.onNodeWithText("Create family").assertIsDisplayed()
        composeRule.onNodeWithText("Scan invite").assertIsDisplayed()
        composeRule.onNodeWithText("Restore backup").assertIsDisplayed()
    }
}
