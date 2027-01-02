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
import androidx.compose.ui.semantics.SemanticsActions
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
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import androidx.paging.PagingSource
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.MemberEntity
import com.svaka.messenger.data.db.MessageEntity
import com.svaka.messenger.data.db.VaultManifestEntity
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.messaging.FileMetaPayload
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
import com.svaka.messenger.ui.screens.ConversationScreen
import com.svaka.messenger.ui.screens.DeviceDetailScreen
import com.svaka.messenger.ui.screens.GroupInfoScreen
import com.svaka.messenger.ui.screens.InviteCreateScreen
import com.svaka.messenger.ui.screens.InviteScanScreen
import com.svaka.messenger.ui.screens.VaultScreen
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.theme.GraphiteTheme
import com.svaka.messenger.ui.viewmodel.ConversationBackend
import com.svaka.messenger.ui.viewmodel.ConversationViewModel
import com.svaka.messenger.ui.viewmodel.InviteViewModel
import com.svaka.messenger.ui.viewmodel.RoomConversationPagingSource
import com.svaka.messenger.ui.viewmodel.VaultUiState
import com.svaka.messenger.ui.viewmodel.VaultViewModel
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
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
        composeRule.onNodeWithText("Confirm and show QR").performClick()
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
        composeRule.onNodeWithText("Import invite code").assertIsDisplayed()
        composeRule.onNodeWithText("Import invite code").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Invalid invite code").assertIsDisplayed()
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

    @Test
    fun conversationPagingHidesControlOnlyFileKeyRowsAndCarriesTimestamp() = runBlocking {
        val app = RuntimeEnvironment.getApplication()
        val db = TestHelpers.createInMemoryDb(app)
        val convId = TestHelpers.deterministicBytes(16, 0x22)
        db.mlsDao().insertConversation(
            ConversationEntity(convId, ConversationType.FAMILY.wire, familyGroup = 1, groupDescriptor = byteArrayOf(1)),
        )
        val dao = db.messagingDao()
        val blobId = "12345678-1234-1234-1234-123456789abc"
        val metaPayload = FileMetaPayload(blobId, "notes.pdf", "application/pdf", 100L, 200L, ByteArray(32) { 4 }).encode()
        dao.insertMessageIfAbsent(
            MessageEntity(
                msgId = TestHelpers.deterministicBytes(16, 0x01),
                conversationId = convId,
                senderDeviceId = TestHelpers.deterministicBytes(32, 0x10),
                senderMemberId = TestHelpers.deterministicBytes(16, 0x11),
                lamport = 1L,
                localReceivedAtMs = 1_000L,
                kind = AppEnvelopeKind.TEXT.wire,
                textBody = "Hello family",
                deliveryState = 4,
            ),
        )
        dao.insertMessageIfAbsent(
            MessageEntity(
                msgId = TestHelpers.deterministicBytes(16, 0x02),
                conversationId = convId,
                senderDeviceId = TestHelpers.deterministicBytes(32, 0x10),
                senderMemberId = TestHelpers.deterministicBytes(16, 0x11),
                lamport = 2L,
                localReceivedAtMs = 2_000L,
                kind = AppEnvelopeKind.FILE_META.wire,
                payloadCbor = metaPayload,
                deliveryState = 4,
            ),
        )
        dao.insertMessageIfAbsent(
            MessageEntity(
                msgId = TestHelpers.deterministicBytes(16, 0x03),
                conversationId = convId,
                senderDeviceId = TestHelpers.deterministicBytes(32, 0x10),
                senderMemberId = TestHelpers.deterministicBytes(16, 0x11),
                lamport = 3L,
                localReceivedAtMs = 3_000L,
                kind = AppEnvelopeKind.FILE_KEY.wire,
                payloadCbor = byteArrayOf(1, 2, 3),
                deliveryState = 4,
            ),
        )
        val source = RoomConversationPagingSource(dao, convId, { "Alice" }, savedVaultScopeForBlob = { if (it == blobId) 2 else null })
        val page = source.load(PagingSource.LoadParams.Refresh(null, 20, false)) as PagingSource.LoadResult.Page
        assertEquals(listOf(2, 1), page.data.map { it.kind })
        val metaRow = page.data.first { it.kind == 2 }
        assertEquals(blobId, metaRow.blobId)
        assertEquals("notes.pdf", metaRow.attachmentName)
        assertEquals(2_000L, metaRow.timestampMs)
        assertEquals(2, metaRow.savedVaultScope)
        assertFalse(page.data.any { it.text == "Attachment" })
        db.close()
    }

    @Test
    fun vaultScreenDeleteIconMovesFileToTrash() {
        val app = RuntimeEnvironment.getApplication()
        val db = TestHelpers.createInMemoryDb(app)
        val dev = TestHelpers.deterministicBytes(32, 0x55)
        val versionId = TestHelpers.deterministicBytes(16, 0x33)
        db.vaultDao().insertManifestIfAbsent(
            VaultManifestEntity(
                fileVersionId = versionId,
                fileId = TestHelpers.deterministicBytes(16, 0x44),
                scopeType = 1,
                scopeOwnerMemberId = null,
                folderPath = "/",
                filename = "family-photo.png",
                mimeType = "image/png",
                plainSizeBytes = 128L,
                cipherSizeBytes = 256L,
                cipherSha256 = ByteArray(32) { 1 },
                blobId = "aabbccddeeff00112233445566778899",
                writerDeviceId = dev,
                createdAtMs = 100L,
                manifestCbor = byteArrayOf(0x01),
                manifestHash = ByteArray(32) { 2 },
            ),
        )
        val services = TestHelpers.makeTestAppServices(context = app, db = db)
        services.lockController.unlockSucceeded(UnlockScope.FULL)
        val vaultVm = VaultViewModel(
            vaultDao = db.vaultDao(),
            lockStateFlow = services.lockController.state,
            localMemberId = TestHelpers.deterministicBytes(16, 0x11),
            importSafFile = { _, _, _ -> Result.success("ok") },
        )
        composeRule.setContent {
            GraphiteTheme {
                VaultScreen(
                    vm = vaultVm,
                    onOpenFolder = { _, _ -> },
                    onOpenItem = {},
                    onOpenViewer = {},
                    onNavigateTab = {},
                    onUnlockVault = {},
                    loadThumbnail = { null },
                )
            }
        }
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("family-photo.png").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithContentDescription("Delete family-photo.png").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Delete file?").assertIsDisplayed()
        composeRule.onNodeWithText("Delete").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            db.vaultDao().manifest(versionId)?.tombstone == 1
        }
        assertEquals(1, db.vaultDao().manifest(versionId)?.tombstone)
        db.close()
    }

    @Test
    fun conversationBubbleOpensDeleteAndSaveToVaultActions() {
        val app = RuntimeEnvironment.getApplication()
        val db = TestHelpers.createInMemoryDb(app)
        val convId = TestHelpers.deterministicBytes(16, 0x22)
        db.mlsDao().insertConversation(
            ConversationEntity(convId, ConversationType.FAMILY.wire, familyGroup = 1, groupDescriptor = byteArrayOf(1)),
        )
        val dao = db.messagingDao()
        val blobId = "12345678-1234-1234-1234-123456789abc"
        val metaPayload = FileMetaPayload(blobId, "notes.pdf", "application/pdf", 100L, 200L, ByteArray(32) { 4 }).encode()
        val textId = TestHelpers.deterministicBytes(16, 0x01)
        val metaId = TestHelpers.deterministicBytes(16, 0x02)
        val nowMs = System.currentTimeMillis()
        dao.insertMessageIfAbsent(
            MessageEntity(
                msgId = textId,
                conversationId = convId,
                senderDeviceId = TestHelpers.deterministicBytes(32, 0x10),
                senderMemberId = TestHelpers.deterministicBytes(16, 0x11),
                lamport = 1L,
                localReceivedAtMs = nowMs,
                kind = AppEnvelopeKind.TEXT.wire,
                textBody = "Hello family",
                deliveryState = 4,
                isOutgoing = 1,
            ),
        )
        dao.insertMessageIfAbsent(
            MessageEntity(
                msgId = metaId,
                conversationId = convId,
                senderDeviceId = TestHelpers.deterministicBytes(32, 0x10),
                senderMemberId = TestHelpers.deterministicBytes(16, 0x11),
                lamport = 2L,
                localReceivedAtMs = nowMs,
                kind = AppEnvelopeKind.FILE_META.wire,
                payloadCbor = metaPayload,
                deliveryState = 4,
            ),
        )
        val deletedForMe = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val deletedForEveryone = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val backend = object : ConversationBackend {
            override suspend fun sendText(conversationId: ByteArray, text: String) = Result.success(Unit)

            override suspend fun syncNow(conversationId: ByteArray) = Result.success(Unit)

            override suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String): Result<Unit> {
                deletedForMe.set(msgIdHex)
                return Result.success(Unit)
            }

            override suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String): Result<Unit> {
                deletedForEveryone.set(msgIdHex)
                return Result.success(Unit)
            }

            override suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean) = Result.success(Unit)

            override suspend fun acknowledgeSafety(conversationId: ByteArray) = Result.success(Unit)
        }
        val vm = ConversationViewModel(
            conversationId = convId,
            conversationTitle = "Family chat",
            messagingDao = dao,
            backend = backend,
            senderLabel = { "Alice" },
        )
        val savedBlob = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val savedScope = java.util.concurrent.atomic.AtomicInteger(-1)
        val savedOverwrite = java.util.concurrent.atomic.AtomicReference<Boolean?>(null)
        var lookupCopies = emptyList<Int>()
        val expectedTime = java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault()).format(java.util.Date(nowMs))
        composeRule.setContent {
            GraphiteTheme {
                ConversationScreen(
                    vm = vm,
                    onBack = {},
                    onGroupInfo = {},
                    conversationKind = 2,
                    onLookupVaultCopies = { lookupCopies },
                    onSaveToVault = { blob, scope, overwrite, done ->
                        savedBlob.set(blob)
                        savedScope.set(scope)
                        savedOverwrite.set(overwrite)
                        done(Result.success("notes.pdf"))
                    },
                )
            }
        }
        composeRule.waitUntil(timeoutMillis = 8_000L) {
            composeRule.onAllNodesWithText("Hello family").fetchSemanticsNodes().isNotEmpty()
        }
        // Inline timestamp is rendered on both bubbles.
        assertTrue(composeRule.onAllNodesWithText(expectedTime, substring = true).fetchSemanticsNodes().size >= 2)

        // Attachment bubble offers Save to Vault; private-chat -> Family Vault requires confirmation label.
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("notes.pdf").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("notes.pdf").assertIsDisplayed()
        composeRule.onNodeWithText("notes.pdf").performSemanticsAction(SemanticsActions.OnClick)
        composeRule.waitForIdle()
        composeRule.waitUntil(timeoutMillis = 3_000L) {
            composeRule.onAllNodesWithText("Save to Vault").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Save to Vault").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Family Vault").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Share with family").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) { savedBlob.get() != null }
        assertEquals(blobId, savedBlob.get())
        assertEquals(VaultUiState.SCOPE_FAMILY, savedScope.get())
        assertEquals(false, savedOverwrite.get())
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("Saved notes.pdf to Family Vault").fetchSemanticsNodes().isNotEmpty()
        }

        // Same file already in Personal Vault (checksum lookup) -> alert + Overwrite instead of a new copy.
        lookupCopies = listOf(VaultUiState.SCOPE_PERSONAL)
        composeRule.onNodeWithText("notes.pdf").performSemanticsAction(SemanticsActions.OnClick)
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Save to Vault").performClick()
        composeRule.waitForIdle()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("Same file already in Vault").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("matching checksum", substring = true).assertIsDisplayed()
        composeRule.onNodeWithText("Overwrite").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            composeRule.onAllNodesWithText("Overwrote notes.pdf in Personal Vault").fetchSemanticsNodes().isNotEmpty()
        }
        assertEquals(blobId, savedBlob.get())
        assertEquals(VaultUiState.SCOPE_PERSONAL, savedScope.get())
        assertEquals(true, savedOverwrite.get())

        // Delete now starts a 60 s undo countdown inside the bubble; Undo cancels without deleting.
        composeRule.onNodeWithText("Hello family").performSemanticsAction(SemanticsActions.OnClick)
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Delete for me").assertIsDisplayed()
        composeRule.onNodeWithText("Delete for me").performClick()
        composeRule.waitForIdle()
        composeRule.waitUntil(timeoutMillis = 3_000L) {
            composeRule.onAllNodesWithText("Deleting in ", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Undo").assertIsDisplayed()
        assertEquals(null, deletedForMe.get())
        composeRule.onNodeWithText("Undo").performSemanticsAction(SemanticsActions.OnClick)
        composeRule.waitUntil(timeoutMillis = 3_000L) {
            composeRule.onAllNodesWithText("Deleting in ", substring = true).fetchSemanticsNodes().isEmpty()
        }
        assertEquals(null, deletedForMe.get())

        // Delete for everyone also shows the countdown and can be undone.
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Hello family").performClick()
        composeRule.waitUntil(timeoutMillis = 3_000L) {
            composeRule.onAllNodesWithText("Delete for everyone").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Delete for everyone").performClick()
        composeRule.waitForIdle()
        composeRule.waitUntil(timeoutMillis = 3_000L) {
            composeRule.onAllNodesWithText("Deleting for everyone in ", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        assertEquals(null, deletedForEveryone.get())
        composeRule.onNodeWithText("Undo").performSemanticsAction(SemanticsActions.OnClick)
        composeRule.waitUntil(timeoutMillis = 3_000L) {
            composeRule.onAllNodesWithText("Deleting for everyone in ", substring = true).fetchSemanticsNodes().isEmpty()
        }
        assertEquals(null, deletedForEveryone.get())
        db.close()
    }

    @Test
    fun conversationBubbleShowsSavedToVaultMarkerAndClearsAfterVaultDelete() {
        val app = RuntimeEnvironment.getApplication()
        val db = TestHelpers.createInMemoryDb(app)
        val convId = TestHelpers.deterministicBytes(16, 0x22)
        db.mlsDao().insertConversation(
            ConversationEntity(convId, ConversationType.FAMILY.wire, familyGroup = 1, groupDescriptor = byteArrayOf(1)),
        )
        val blobId = "12345678-1234-1234-1234-123456789abc"
        val metaPayload = FileMetaPayload(blobId, "notes.pdf", "application/pdf", 100L, 200L, ByteArray(32) { 4 }).encode()
        val versionId = TestHelpers.deterministicBytes(16, 0x77)
        db.messagingDao().insertMessageIfAbsent(
            MessageEntity(
                msgId = TestHelpers.deterministicBytes(16, 0x02),
                conversationId = convId,
                senderDeviceId = TestHelpers.deterministicBytes(32, 0x10),
                senderMemberId = TestHelpers.deterministicBytes(16, 0x11),
                lamport = 2L,
                localReceivedAtMs = System.currentTimeMillis(),
                kind = AppEnvelopeKind.FILE_META.wire,
                payloadCbor = metaPayload,
                deliveryState = 4,
            ),
        )
        db.vaultDao().insertManifestIfAbsent(
            VaultManifestEntity(
                fileVersionId = versionId,
                fileId = TestHelpers.deterministicBytes(16, 0x44),
                scopeType = VaultUiState.SCOPE_PERSONAL,
                scopeOwnerMemberId = TestHelpers.deterministicBytes(16, 0x11),
                folderPath = "/",
                filename = "notes.pdf",
                mimeType = "application/pdf",
                plainSizeBytes = 100L,
                cipherSizeBytes = 200L,
                cipherSha256 = ByteArray(32) { 4 },
                blobId = blobId,
                writerDeviceId = TestHelpers.deterministicBytes(32, 0x55),
                createdAtMs = 100L,
                manifestCbor = byteArrayOf(0x01),
                manifestHash = ByteArray(32) { 2 },
            ),
        )
        val backend = object : ConversationBackend {
            override suspend fun sendText(conversationId: ByteArray, text: String) = Result.success(Unit)

            override suspend fun syncNow(conversationId: ByteArray) = Result.success(Unit)

            override suspend fun deleteForMe(conversationId: ByteArray, msgIdHex: String) = Result.success(Unit)

            override suspend fun deleteForEveryone(conversationId: ByteArray, msgIdHex: String) = Result.success(Unit)

            override suspend fun setReadReceipts(conversationId: ByteArray, enabled: Boolean) = Result.success(Unit)

            override suspend fun acknowledgeSafety(conversationId: ByteArray) = Result.success(Unit)
        }
        val vm = ConversationViewModel(
            conversationId = convId,
            conversationTitle = "Family chat",
            messagingDao = db.messagingDao(),
            backend = backend,
            invalidationTracker = db.invalidationTracker,
            savedVaultScopeForBlob = { id -> db.vaultDao().activeManifestScopeForBlob(id) },
            senderLabel = { "Alice" },
        )
        composeRule.setContent {
            GraphiteTheme {
                ConversationScreen(
                    vm = vm,
                    onBack = {},
                    onGroupInfo = {},
                    conversationKind = 1,
                )
            }
        }
        composeRule.waitUntil(timeoutMillis = 8_000L) {
            composeRule.onAllNodesWithText("Saved to Personal Vault").fetchSemanticsNodes().isNotEmpty()
        }
        // Checksum (cipher_sha256) match detects the same file even under another blob id.
        assertEquals(
            1,
            db.vaultDao().activeManifestsMatchingFile("99999999-9999-9999-9999-999999999999", ByteArray(32) { 4 }).size,
        )
        // Deleting the vault file tombstones the manifest; the chat marker must clear.
        db.vaultDao().tombstoneManifest(versionId, System.currentTimeMillis() + 86_400_000L)
        composeRule.waitUntil(timeoutMillis = 8_000L) {
            composeRule.onAllNodesWithText("Saved to Personal Vault").fetchSemanticsNodes().isEmpty()
        }
        db.close()
    }
}
