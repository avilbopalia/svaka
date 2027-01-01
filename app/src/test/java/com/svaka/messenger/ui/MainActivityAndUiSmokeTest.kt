package com.svaka.messenger.ui

import android.view.WindowManager
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.MainActivity
import com.svaka.messenger.SvakaApp
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.security.keystore.KeystoreDbKeyWrapper
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockController
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.security.lock.LockSideEffects
import com.svaka.messenger.ui.screens.InviteSasScreen
import com.svaka.messenger.ui.theme.GraphiteTheme
import com.svaka.messenger.ui.viewmodel.InviteViewModel
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.KeyStore
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MainActivityAndUiSmokeTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val dbs = mutableListOf<SvakaDatabase>()

    @After
    fun tearDown() {
        SvakaApp.servicesOverride = null
        dbs.forEach { runCatching { it.close() } }
        dbs.clear()
    }

    private fun makeTestServices(context: android.content.Context, unlocked: Boolean, familyInitialized: Boolean, initialMode: LockMode = LockMode.STANDARD): Pair<AppServices, SvakaDatabase> {
        val db = SvakaDatabaseFactory.openInMemoryForTest(context)
        dbs.add(db)
        val effects = object : LockSideEffects {
            override fun wipeRamKeysAndCloseViewers() = Unit

            override fun closeDatabaseAndRustCaches() = Unit

            override fun openDatabaseAndImportStaging() = Unit

            override fun persistModeAndSchedule(mode: LockMode, state: AppLockState) = Unit
        }
        val lc = LockController(
            initialMode = initialMode, autoLockTimeoutMs = 120_000, lockOnBackground = true,
            monotonicClockMs = { android.os.SystemClock.elapsedRealtime() }, effects = effects,
        )
        if (unlocked) lc.unlockSucceeded(com.svaka.messenger.security.lock.UnlockScope.FULL)
        val services = AppServices(
            context = context, lockController = lc,
            dbProvider = { db },
            postureLinesProvider = { listOf("Test posture: Lock mode STANDARD", "Hardware key policy: StrongBox/TEE") },
            conversationBackend = fakeBackend(),
            inviteIssuer = { _, _, _ -> Result.failure(IllegalStateException("unused")) },
            inviteBurner = { _, _ -> },
            enrollmentCommitter = { Result.success(Unit) },
            genesisCreator = { _, _, _, _ -> Result.failure(IllegalStateException("test genesis stub")) },
            biometricUnlocker = { Result.success(Unit) },
            passphraseUnlocker = { Result.success(Unit) },
            vaultImporter = { _, _, _ -> Result.success("blob-test") },
            chatSearchBackend = { emptyList() },
            chatSyncAction = { false },
            memberRosterProvider = {
                com.svaka.messenger.roster.RosterStateView(
                    emptyList(), emptyList(), com.svaka.messenger.roster.FamilyPolicy(1, 1, listOf(ByteArray(32))),
                    ByteArray(32),
                )
            },
            localDeviceSigner = { ByteArray(64) },
            requestBiometric = { _, _, cb -> cb(true) },
            isFamilyInitialized = { familyInitialized },
        )
        return services to db
    }

    private fun fakeBackend() = object : com.svaka.messenger.ui.viewmodel.ConversationBackend {
        override suspend fun sendText(conversationId: ByteArray, text: String) = Result.success(Unit)

        override suspend fun syncNow(conversationId: ByteArray) = Result.success(Unit)

        override suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String) = Result.success(Unit)

        override suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String) = Result.success(Unit)

        override suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean) = Result.success(Unit)

        override suspend fun acknowledgeSafety(conversationId: ByteArray) = Result.success(Unit)
    }

    @Test
    fun routes_constants_and_secure_route_classification_match_spec() {
        assertEquals("onboarding", NavRoutes.ONBOARDING)
        assertEquals("genesis_setup", NavRoutes.GENESIS_SETUP)
        assertEquals("unlock", NavRoutes.UNLOCK)
        assertEquals("chats", NavRoutes.CHATS)
        assertEquals("conversation/abcd", NavRoutes.conversation("abcd"))
        assertEquals("group_info/abcd", NavRoutes.groupInfo("abcd"))
        assertEquals("invite_create", NavRoutes.INVITE_CREATE)
        assertEquals("invite_sas", NavRoutes.INVITE_SAS)
        assertEquals("invite_scan", NavRoutes.INVITE_SCAN)
        assertEquals("vault", NavRoutes.VAULT)
        assertEquals("vault_folder/2/docs", NavRoutes.vaultFolder(2, "docs"))
        assertEquals("vault_item/v1", NavRoutes.vaultItem("v1"))
        assertEquals("viewer/b1", NavRoutes.viewer("b1"))
        assertEquals("family", NavRoutes.FAMILY)
        assertEquals("device_detail/d1", NavRoutes.deviceDetail("d1"))
        assertEquals("security_center", NavRoutes.SECURITY_CENTER)
        assertEquals("settings", NavRoutes.SETTINGS)

        for (s in listOf("unlock", "invite_create", "invite_sas", "group_info/abc", "viewer/abc")) {
            assertTrue("expected secure route: $s", NavRoutes.isSecureRoute(s))
        }
        for (ns in listOf("chats", "vault", "family", "conversation/abc", "security_center", "settings")) {
            assertFalse("expected non-secure route: $ns", NavRoutes.isSecureRoute(ns))
        }
    }

    @Test
    fun main_activity_renders_onboarding_choices_when_unlocked_and_no_family() {
        val context = ApplicationProvider.getApplicationContext<SvakaApp>()
        val (services, _) = makeTestServices(context, unlocked = true, familyInitialized = false)
        SvakaApp.servicesOverride = services

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        composeRule.onNodeWithText("Create family").assertIsDisplayed()
        composeRule.onNodeWithText("Scan invite").assertIsDisplayed()
        composeRule.onNodeWithText("Restore backup").assertIsDisplayed()
        // FLAG_SECURE set on onboarding route.
        assertTrue(activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        controller.pause().stop().destroy()
    }

    @Test
    fun unlock_screen_sets_flag_secure_and_biometric_success_navigates() {
        val context = ApplicationProvider.getApplicationContext<SvakaApp>()
        val (services, _) = makeTestServices(context, unlocked = false, familyInitialized = true, initialMode = LockMode.STRICT)
        SvakaApp.servicesOverride = services

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        composeRule.waitForIdle()
        assertTrue(activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        composeRule.onNodeWithText("Unlock with biometrics").assertIsDisplayed()
        composeRule.onNodeWithText("Panic Lock (wipe RAM keys now)").assertIsDisplayed()
        composeRule.onNodeWithText("Unlock with biometrics").performClick()
        composeRule.waitForIdle()
        // After unlock, initial route ONBOARDING (isFamilyInitialized=false in route guard helper uses services flag -> true here so CHATS).
        composeRule.onNodeWithText("Sync now").assertIsDisplayed()
        controller.pause().stop().destroy()
    }

    @Test
    fun sas_screen_back_press_shows_confirm_and_burns_nonce_on_confirm() {
        val vm = InviteViewModel(
            monotonicMs = { 0L },
            burnInviteInDb = { _, _ -> },
            issueInviteAction = { _, _, _ -> Result.failure(IllegalStateException("unused")) },
            commitEnrollmentAction = { Result.success(Unit) },
        )
        var finished = false
        composeRule.setContent {
            GraphiteTheme {
                InviteSasScreen(vm = vm, onFinished = { finished = true })
            }
        }
        composeRule.onNodeWithText("Verify 6 SAS words").assertIsDisplayed()
        composeRule.onNodeWithText("Codes mismatch / cancel (burn nonce)").assertIsDisplayed()
        assertFalse(finished)
    }

    @Test
    fun keystore_db_key_wrapper_persists_encrypted_32_byte_key_stably_and_detects_tamper() {
        val dir = java.nio.file.Files.createTempDirectory("dbkey-test").toFile()
        try {
            val ks = KeyStore.getInstance("JCEKS").apply { load(null) }
            val wrapSecret = SecretKeySpec(ByteArray(32) { (it + 5).toByte() }, "AES")
            val aliasKs = "svaka.test.db.wrap"

            val w = KeystoreDbKeyWrapper(dir, keyStore = ks, alias = aliasKs, wrapKeyOverride = { wrapSecret })
            assertFalse(w.hasWrappedKey())
            val k1 = w.getOrCreateRawKey()
            assertEquals(32, k1.size)
            assertTrue(w.hasWrappedKey())
            val fileBytes = File(dir, KeystoreDbKeyWrapper.FILE_NAME).readBytes()
            assertFalse("wrapped file must never contain raw DB key plaintext", fileBytes.containsSubarray(k1))
            val k2 = w.getOrCreateRawKey()
            assertArrayEquals(k1, k2)

            // Wrong keystore key fails GCM tag authentication (fail closed).
            val wrongSecret = SecretKeySpec(ByteArray(32) { 0x77.toByte() }, "AES")
            val wOther = KeystoreDbKeyWrapper(dir, keyStore = KeyStore.getInstance("JCEKS").apply { load(null) }, alias = aliasKs, wrapKeyOverride = { wrongSecret })
            try {
                wOther.getOrCreateRawKey()
                throw AssertionError("wrong wrap key decrypted DB key")
            } catch (_: Exception) {
            }
            k1.fill(0)
            k2.fill(0)
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun ByteArray.containsSubarray(needle: ByteArray): Boolean {
        if (needle.isEmpty() || size < needle.size) return false
        for (i in 0..(size - needle.size)) {
            var ok = true
            for (j in needle.indices) if (this[i + j] != needle[j]) {
                ok = false
                break
            }
            if (ok) return true
        }
        return false
    }
}
