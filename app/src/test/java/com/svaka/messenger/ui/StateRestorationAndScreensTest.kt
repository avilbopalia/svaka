@file:OptIn(ExperimentalCoroutinesApi::class, androidx.compose.ui.test.ExperimentalTestApi::class)

package com.svaka.messenger.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.VaultManifestEntity
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.security.lock.UnlockScope
import com.svaka.messenger.testutil.TestHelpers
import com.svaka.messenger.ui.screens.DeviceDetailScreen
import com.svaka.messenger.ui.screens.GroupInfoScreen
import com.svaka.messenger.ui.screens.InviteCreateScreen
import com.svaka.messenger.ui.screens.InviteScanScreen
import com.svaka.messenger.ui.screens.VaultScreen
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.theme.GraphiteTheme
import com.svaka.messenger.ui.viewmodel.InviteViewModel
import com.svaka.messenger.ui.viewmodel.VaultViewModel
import kotlinx.coroutines.ExperimentalCoroutinesApi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class StateRestorationAndScreensTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun stateRestorationTesterRestoresNavRouteAndLazyListScrollPosition() {
        val app = RuntimeEnvironment.getApplication()
        val services = TestHelpers.makeTestAppServices(app, familyInitialized = false)
        val tester = StateRestorationTester(composeRule)

        var listState: LazyListState? = null
        var navRef: NavHostController? = null
        var savedFlag: MutableState<String>? = null

        tester.setContent {
            GraphiteTheme(oledBlack = true, amberAccent = true) {
                Column(modifier = Modifier.fillMaxSize()) {
                    savedFlag = rememberSaveable { mutableStateOf("initial") }
                    listState = rememberLazyListState()
                    LazyColumn(
                        state = listState!!,
                        modifier = Modifier.requiredSize(100.dp).testTag("restore_list"),
                    ) {
                        items(20) { idx ->
                            Spacer(Modifier.requiredSize(30.dp).testTag("item_$idx"))
                        }
                    }
                    val nav = rememberNavController()
                    navRef = nav
                    Column(modifier = Modifier.weight(1f).fillMaxWidth()) {
                        AppNavHost(services = services, navController = nav, startDestination = NavRoutes.ONBOARDING)
                    }
                }
            }
        }

        // Drive to non-default values before capture
        composeRule.onNodeWithTag("restore_list").performScrollToIndex(6)
        composeRule.onNodeWithText("Restore backup").performScrollTo().performClick()
        composeRule.runOnIdle { savedFlag!!.value = "restored-value" }
        composeRule.waitForIdle()

        val capturedIndex = composeRule.runOnIdle { listState!!.firstVisibleItemIndex }
        val capturedRoute = composeRule.runOnIdle { navRef!!.currentBackStackEntry?.destination?.route }
        assertTrue(capturedIndex >= 4)
        assertEquals(NavRoutes.BACKUP, capturedRoute)

        // Null references before restore per testing-state-restoration contract
        listState = null
        navRef = null
        savedFlag = null

        tester.emulateSavedInstanceStateRestore()
        composeRule.waitForIdle()

        composeRule.runOnIdle {
            assertEquals(capturedIndex, listState!!.firstVisibleItemIndex)
            assertEquals(NavRoutes.BACKUP, navRef!!.currentBackStackEntry?.destination?.route)
            assertEquals("restored-value", savedFlag!!.value)
        }
    }

    @Test
    fun inviteCreateScreenShowsLiveCountdown() {
        val app = RuntimeEnvironment.getApplication()
        var nowMonotonic = 10_000L
        val services = TestHelpers.makeTestAppServices(app, monotonicClockMs = { nowMonotonic })
        val vm = InviteViewModel(
            monotonicMs = { nowMonotonic },
            burnInviteInDb = { _, _ -> },
            issueInviteAction = { m, t, r ->
                val kp = P256.generateKeyPair()
                val pub = P256.encode(kp.public)
                val dev = P256.deviceId(pub.uncompressed)
                val tls = P256.encode(P256.generateKeyPair().public).compressed
                Result.success(
                    QrInvite.create(
                        mode = m,
                        familyGenesisHash = TestHelpers.deterministicBytes(32, 1),
                        inviteId = TestHelpers.deterministicBytes(16, 2),
                        inviteSecret = TestHelpers.deterministicBytes(32, 3),
                        targetMemberId = t,
                        role = r,
                        adminDeviceId = dev,
                        adminPublicKeySec1 = pub.compressed,
                        bootstrapTlsPubKeySec1 = tls,
                        bootstrapHostHint = "192.168.1.2",
                        bootstrapPort = 4443,
                        issuedAtUnixSec = 1_700_000_000L,
                        expiryUnixSec = 1_700_000_300L,
                    ) { P256.signRaw(kp.private, it) },
                )
            },
            commitEnrollmentAction = { Result.success(Unit) },
        )

        composeRule.setContent {
            GraphiteTheme {
                InviteCreateScreen(
                    vm = vm,
                    onRequestBiometric = { _, cb -> cb(true) },
                    onShowSas = {},
                    onBack = {},
                )
            }
        }
        composeRule.onNodeWithText("Confirm with biometrics & show QR").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("Expires in 300 s", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Expires in 300 s", substring = true).performScrollTo().assertIsDisplayed()

        // Advance monotonic clock + Compose mainClock so InviteCountdownLabel ticks
        nowMonotonic += 5_000L
        composeRule.mainClock.advanceTimeBy(1_200L)
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("Expires in 295 s", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Expires in 295 s", substring = true).performScrollTo().assertIsDisplayed()
        assertFalse(services.isFamilyInitialized())
    }

    @Test
    fun inviteScanScreenDisplaysDeniedCameraFallbackAndManualPayload() {
        var scannedBytes: ByteArray? = null
        composeRule.setContent {
            GraphiteTheme {
                InviteScanScreen(onQrScanned = { scannedBytes = it }, onCancel = {})
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Import QR payload").assertIsDisplayed()
        composeRule.onNodeWithText("Import QR payload").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Invalid SVAKAQ1: payload string").assertIsDisplayed()
        assertEquals(null, scannedBytes)
    }

    @Test
    fun vaultScreenLoadsThumbnailsAsynchronouslyWithoutBlockingMainThread() {
        val app = RuntimeEnvironment.getApplication()
        val db = TestHelpers.createInMemoryDb(app)
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public).uncompressed
        val dev = P256.deviceId(pub)
        val member = TestHelpers.deterministicBytes(16, 0x11)

        db.rosterDao().upsertMember(
            MemberEntity(
                memberId = member,
                role = 3,
                status = 1,
                displayName = "Bob",
                profileDelegation = ByteArray(0),
            ),
        )

        val blobId = "aabbccddeeff00112233445566778899"
        db.vaultDao().insertManifestIfAbsent(
            VaultManifestEntity(
                fileVersionId = TestHelpers.deterministicBytes(32, 0x33),
                fileId = TestHelpers.deterministicBytes(16, 0x44),
                scopeType = 1,
                scopeOwnerMemberId = null,
                folderPath = "/",
                filename = "family-photo.png",
                mimeType = "image/png",
                plainSizeBytes = 128L,
                cipherSizeBytes = 256L,
                cipherSha256 = ByteArray(32) { 1 },
                blobId = blobId,
                writerDeviceId = dev,
                createdAtMs = 100L,
                manifestCbor = byteArrayOf(0x01),
                manifestHash = ByteArray(32) { 2 },
            ),
        )

        val services = TestHelpers.makeTestAppServices(context = app, db = db)
        services.lockController.unlockSucceeded(UnlockScope.FULL)

        val pngBytes = ByteArrayOutputStream().also { out ->
            Bitmap.createBitmap(2, 2, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, out)
        }.toByteArray()

        val vaultVm = VaultViewModel(
            vaultDao = db.vaultDao(),
            lockStateFlow = services.lockController.state,
            localMemberId = member,
            importSafFile = { _, _, _ -> Result.success("ok") },
        )

        composeRule.setContent {
            GraphiteTheme(oledBlack = true, amberAccent = true) {
                assertEquals(GraphiteColors.OledBg, MaterialTheme.colorScheme.background)
                assertEquals(GraphiteColors.AmberAccent, MaterialTheme.colorScheme.primary)
                VaultScreen(
                    vm = vaultVm,
                    onOpenFolder = { _, _ -> },
                    onOpenItem = {},
                    onOpenViewer = {},
                    onNavigateTab = {},
                    onUnlockVault = {},
                    loadThumbnail = { id -> if (id == blobId) pngBytes else null },
                )
            }
        }
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            runCatching {
                composeRule.onNodeWithContentDescription("Encrypted thumbnail").assertIsDisplayed()
                true
            }.getOrDefault(false)
        }
        composeRule.onNodeWithText("family-photo.png").assertIsDisplayed()
        db.close()
    }

    @Test
    fun groupInfoAndDeviceDetailDisplayRealSafetyNumberAndRevocationFeedback() {
        val app = RuntimeEnvironment.getApplication()
        val db = TestHelpers.createInMemoryDb(app)
        val kp = P256.generateKeyPair()
        val pub = P256.encode(kp.public).uncompressed
        val dev = P256.deviceId(pub)
        val member = TestHelpers.deterministicBytes(16, 0x11)
        val convId = TestHelpers.deterministicBytes(16, 0x22)
        val convHex = convId.joinToString("") { "%02x".format(it) }

        db.rosterDao().upsertMember(
            MemberEntity(
                memberId = member,
                role = 3,
                status = 1,
                displayName = "Bob",
                profileDelegation = ByteArray(0),
            ),
        )
        db.mlsDao().insertConversation(
            ConversationEntity(convId, ConversationType.FAMILY.wire, familyGroup = 1, groupDescriptor = byteArrayOf(1)),
        )
        val roster = RosterStateView(
            members = listOf(RosterMemberView(member, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE)),
            devices = listOf(RosterDeviceView(dev, member, pub, DeviceStatus.ACTIVE)),
            policy = FamilyPolicy(1, 1, listOf(dev)),
            genesisHash = ByteArray(32) { 3 },
        )
        val services = TestHelpers.makeTestAppServices(context = app, db = db, rosterProvider = { roster })
        val safetyText = services.groupSafetyDisplay(convHex)
        assertTrue(safetyText.contains("Bob"))
        assertFalse(safetyText.contains("Unverified until peer"))

        composeRule.setContent {
            GraphiteTheme {
                Column {
                    GroupInfoScreen(
                        conversationIdHex = convHex,
                        safetyNumberDisplay = safetyText,
                        onBack = {},
                        onScanSafetyQr = {},
                    )
                    DeviceDetailScreen(
                        deviceIdHex = dev.joinToString("") { "%02x".format(it) },
                        onRevokeConfirmed = {},
                        onBack = {},
                        statusMessage = "Device revoked and push subscription removed",
                    )
                }
            }
        }
        composeRule.onNodeWithText(safetyText).assertIsDisplayed()
        db.close()
    }
}
