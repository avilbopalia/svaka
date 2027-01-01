package com.svaka.messenger.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.screens.AssetDocumentScreen
import com.svaka.messenger.ui.screens.BackupScreen
import com.svaka.messenger.ui.screens.CallScreen
import com.svaka.messenger.ui.screens.ChatsScreen
import com.svaka.messenger.ui.screens.ConversationScreen
import com.svaka.messenger.ui.screens.DeviceDetailScreen
import com.svaka.messenger.ui.screens.FamilyScreen
import com.svaka.messenger.ui.screens.GenesisSetupScreen
import com.svaka.messenger.ui.screens.GroupInfoScreen
import com.svaka.messenger.ui.screens.InviteCreateScreen
import com.svaka.messenger.ui.screens.InviteSasScreen
import com.svaka.messenger.ui.screens.InviteScanScreen
import com.svaka.messenger.ui.screens.OnboardingScreen
import com.svaka.messenger.ui.screens.SecurityCenterScreen
import com.svaka.messenger.ui.screens.SettingsScreen
import com.svaka.messenger.ui.screens.UnlockScreen
import com.svaka.messenger.ui.screens.VaultFolderScreen
import com.svaka.messenger.ui.screens.VaultItemScreen
import com.svaka.messenger.ui.screens.VaultScreen
import com.svaka.messenger.ui.screens.ViewerScreen
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.wire.bytes
import com.svaka.messenger.wire.decodeCanonicalMap
import kotlinx.coroutines.launch

@Composable
fun AppNavHost(
    services: AppServices,
    navController: NavHostController = rememberNavController(),
    startDestination: String? = null,
) {
    val lockState by services.lockController.state.collectAsState()
    val backStack by navController.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route

    SecureFlagEffect(currentRoute = currentRoute)

    // Route guard: STARTUP_LOCKED / STRICT_LOCKED always land on unlock; never render DB screens.
    LaunchedEffect(lockState) {
        if (lockState == AppLockState.STARTUP_LOCKED || lockState == AppLockState.STRICT_LOCKED) {
            if (currentRoute != null && currentRoute != NavRoutes.UNLOCK && currentRoute != NavRoutes.ONBOARDING) {
                navController.navigate(NavRoutes.UNLOCK) {
                    popUpTo(navController.graph.startDestinationId) { inclusive = true }
                    launchSingleTop = true
                }
            }
        }
    }

    val startRoute = startDestination ?: services.initialRoute()

    // Shared ViewModels surviving route transitions (invite flow shares state between QR and SAS screens).
    val inviteVm = remember { services.inviteVm() }
    val unlockVm = remember { services.unlockVm() }
    val settingsVm = remember { services.settingsVm() }
    val bridge = services.enrollmentBridge
    val bridgeStatus by bridge.statusText.collectAsState()

    LaunchedEffect(bridge) {
        bridge.sasWords.collect { words -> inviteVm.onBridgeSasWords(words) }
    }
    LaunchedEffect(bridge) {
        bridge.completion.collect { outcome -> inviteVm.onBridgeCompletion(outcome) }
    }

    fun activityBiometric(title: String, cb: (Boolean) -> Unit) {
        val act = navController.context.findActivity()
        if (act != null) services.requestBiometric(act, title, cb) else cb(false)
    }

    NavHost(
        navController = navController,
        startDestination = startRoute,
        modifier = Modifier.background(GraphiteColors.Bg),
    ) {
        composable(NavRoutes.ONBOARDING) {
            val vm = remember { services.onboardingVm() }
            OnboardingScreen(
                vm = vm,
                onNavigate = { route -> navController.navigate(route) },
                onOpenScan = { navController.navigate(NavRoutes.INVITE_SCAN) },
                onRequestBiometric = { title, cb -> activityBiometric(title, cb) },
            )
        }

        composable(NavRoutes.GENESIS_SETUP) {
            val fp = navController.previousBackStackEntry?.savedStateHandle?.get<String>("genesisFp") ?: ""
            GenesisSetupScreen(genesisFingerprint = fp, onDone = { navController.navigate(NavRoutes.CHATS) { popUpTo(NavRoutes.GENESIS_SETUP) { inclusive = true } } })
        }

        composable(NavRoutes.UNLOCK) {
            UnlockScreen(
                vm = unlockVm,
                onRequestBiometric = { title, cb -> activityBiometric(title, cb) },
                onUnlocked = {
                    val dest = if (services.isFamilyInitialized()) NavRoutes.CHATS else NavRoutes.ONBOARDING
                    navController.navigate(dest) { popUpTo(NavRoutes.UNLOCK) { inclusive = true } }
                },
            )
        }

        composable(NavRoutes.CHATS) {
            val vm = remember { services.chatsVm() }
            LaunchedEffect(Unit) { vm.refresh() }
            ChatsScreen(
                vm = vm, syncLabel = lockState.name.take(8),
                onOpenConversation = { hex -> navController.navigate(NavRoutes.conversation(hex)) },
                onNavigateTab = { route -> navController.navigate(route) { launchSingleTop = true } },
                onInvite = { navController.navigate(NavRoutes.INVITE_CREATE) },
                onScan = { navController.navigate(NavRoutes.INVITE_SCAN) },
                onPanicLock = { services.lockController.panicLock() },
                onSettings = { navController.navigate(NavRoutes.SETTINGS) },
            )
        }

        composable(
            route = NavRoutes.CONVERSATION_PATTERN,
            arguments = listOf(navArgument("conversationIdHex") { type = NavType.StringType }),
        ) { entry ->
            val hex = entry.arguments?.getString("conversationIdHex") ?: ""
            val convVm = remember(hex, lockState) { services.conversationVm(hex) }
            if (convVm == null) {
                LockedPlaceholder(onUnlock = { navController.navigate(NavRoutes.UNLOCK) })
            } else {
                val convScope = androidx.compose.runtime.rememberCoroutineScope()
                ConversationScreen(
                    vm = convVm,
                    onBack = { navController.popBackStack() },
                    onGroupInfo = { navController.navigate(NavRoutes.groupInfo(hex)) },
                    onAttachUri = { uri ->
                        convScope.launch { services.importAttachmentFromUri(hex, uri) }
                    },
                    onVoiceRecorded = { file, durationMs ->
                        convScope.launch { services.importVoiceNoteFile(hex, file, durationMs) }
                    },
                    onCall = { navController.navigate(NavRoutes.call(hex)) },
                    onBackfill = {
                        activityBiometric("Approve history backfill") { ok ->
                            if (ok) convScope.launch { services.backfillHistory(hex) }
                        }
                    },
                    openPlaintextForBlob = { blobId -> services.openPlaintextForBlob(blobId) },
                    mediaRegistry = services.mediaDataSourceRegistry,
                    onOpenImage = { blobId -> navController.navigate(NavRoutes.viewer(blobId)) },
                )
            }
        }

        composable(
            route = NavRoutes.GROUP_INFO_PATTERN,
            arguments = listOf(navArgument("conversationIdHex") { type = NavType.StringType }),
        ) { entry ->
            val hex = entry.arguments?.getString("conversationIdHex") ?: ""
            GroupInfoScreen(
                conversationIdHex = hex,
                safetyNumberDisplay = "Unverified until peer member safety keys loaded",
                onBack = { navController.popBackStack() },
                onScanSafetyQr = { navController.navigate(NavRoutes.INVITE_SCAN) },
            )
        }

        composable(NavRoutes.INVITE_CREATE) {
            InviteCreateScreen(
                vm = inviteVm,
                onRequestBiometric = { title, cb -> activityBiometric(title, cb) },
                onShowSas = { navController.navigate(NavRoutes.INVITE_SAS) },
                onBack = { navController.popBackStack() },
            )
        }

        composable(NavRoutes.INVITE_SAS) {
            InviteSasScreen(
                vm = inviteVm,
                onFinished = { navController.navigate(NavRoutes.CHATS) { popUpTo(NavRoutes.CHATS) { inclusive = true } } },
                onConfirmMatch = { bridge.confirmMatch() },
                onCancelOrMismatch = {
                    bridge.cancelAndBurnLocally()
                    inviteVm.cancelAndBurn()
                },
                bridgeStatusText = bridgeStatus,
            )
        }

        composable(NavRoutes.INVITE_SCAN) {
            InviteScanScreen(
                onQrScanned = { bytes ->
                    // Verify admin signature over canonical QR + expiry using pinned hash inside QR (TOFU for bootstrap),
                    // never fabricate SAS words before an authenticated handshake produces them.
                    runCatching {
                        val map = decodeCanonicalMap(bytes)
                        val genesisHash = map.bytes(3)
                        QrInvite.decodeAndVerify(bytes, genesisHash, System.currentTimeMillis() / 1000L)
                    }.onSuccess { invite ->
                        services.startJoinerBootstrapFromQr(bytes, invite)
                        navController.navigate(NavRoutes.INVITE_SAS)
                    }
                },
                onCancel = { navController.popBackStack() },
            )
        }

        composable(NavRoutes.VAULT) {
            val vm = remember(lockState) { services.vaultVm() }
            VaultScreen(
                vm = vm,
                onOpenFolder = { scope, folder -> navController.navigate(NavRoutes.vaultFolder(scope, folder)) },
                onOpenItem = { vHex -> navController.navigate(NavRoutes.vaultItem(vHex)) },
                onOpenViewer = { blob -> navController.navigate(NavRoutes.viewer(blob)) },
                onNavigateTab = { route -> navController.navigate(route) { launchSingleTop = true } },
                onUnlockVault = { activityBiometric("Unlock vault") { ok -> if (ok) services.lockController.unlockSucceeded(com.svaka.messenger.security.lock.UnlockScope.VAULT_ONLY) } },
                loadThumbnail = { blobId -> services.thumbnailCache.get("vault", blobId) },
            )
        }

        composable(
            route = NavRoutes.VAULT_FOLDER_PATTERN,
            arguments = listOf(
                navArgument("scope") { type = NavType.IntType },
                navArgument("folderId") { type = NavType.StringType },
            ),
        ) { entry ->
            VaultFolderScreen(
                scope = entry.arguments?.getInt("scope") ?: 1,
                folderId = entry.arguments?.getString("folderId") ?: "",
                onBack = { navController.popBackStack() },
            )
        }

        composable(
            route = NavRoutes.VAULT_ITEM_PATTERN,
            arguments = listOf(navArgument("fileVersionIdHex") { type = NavType.StringType }),
        ) { entry ->
            val versionHex = entry.arguments?.getString("fileVersionIdHex") ?: ""
            VaultItemScreen(
                versionIdHex = versionHex,
                onBack = { navController.popBackStack() },
                onOpenViewer = { versionId ->
                    val blobId = services.blobIdForVersionHex(versionId) ?: versionId
                    navController.navigate(NavRoutes.viewer(blobId))
                },
                onExportFile = { uri -> services.exportVaultVersionToUri(uri, versionHex) },
            )
        }

        composable(
            route = NavRoutes.VIEWER_PATTERN,
            arguments = listOf(navArgument("blobIdHex") { type = NavType.StringType }),
        ) { entry ->
            val blobId = entry.arguments?.getString("blobIdHex") ?: ""
            ViewerScreen(
                blobId = blobId, lockState = lockState,
                onClose = { navController.popBackStack() },
                openPlaintextForBlob = { services.openPlaintextForBlob(it) },
                thumbnailCache = services.thumbnailCache,
            )
        }

        composable(NavRoutes.FAMILY) {
            val familyVm = remember { services.familyVm() }
            FamilyScreen(
                vm = familyVm,
                onOpenDevice = { hex -> navController.navigate(NavRoutes.deviceDetail(hex)) },
                onInvite = { navController.navigate(NavRoutes.INVITE_CREATE) },
                onSecurityCenter = { navController.navigate(NavRoutes.SECURITY_CENTER) },
                onNavigateTab = { route -> navController.navigate(route) { launchSingleTop = true } },
            )
        }

        composable(
            route = NavRoutes.DEVICE_DETAIL_PATTERN,
            arguments = listOf(navArgument("deviceIdHex") { type = NavType.StringType }),
        ) { entry ->
            val familyVm = remember { services.familyVm() }
            val devHex = entry.arguments?.getString("deviceIdHex") ?: ""
            DeviceDetailScreen(
                deviceIdHex = devHex,
                onRevokeConfirmed = { targetHex ->
                    val targetBytes = AppServices.hexToBytes(targetHex)
                    val repo = services.repositoryOrNull()
                    if (targetBytes == null || repo == null) return@DeviceDetailScreen
                    activityBiometric("Revoke this device") { ok ->
                        familyVm.revokeDeviceAfterBiometric(ok, targetBytes, repo, services.databaseOrNull())
                    }
                },
                onBack = { navController.popBackStack() },
            )
        }

        composable(NavRoutes.SECURITY_CENTER) {
            val secVm = remember(lockState) { services.securityCenterVmOrNull() }
            if (secVm != null) {
                SecurityCenterScreen(
                    vm = secVm,
                    onBack = { navController.popBackStack() },
                    onNavigateTab = { route -> navController.navigate(route) { launchSingleTop = true } },
                )
            } else {
                LockedPlaceholder(onUnlock = { navController.navigate(NavRoutes.UNLOCK) })
            }
        }

        composable(NavRoutes.SETTINGS) {
            SettingsScreen(
                vm = settingsVm,
                onRequestBiometric = { title, cb -> activityBiometric(title, cb) },
                onBackup = { navController.navigate(NavRoutes.BACKUP) },
                onOfflineSync = { navController.navigate(NavRoutes.vaultFolder(2, "offline-sync")) },
                onOfflineHelp = { navController.navigate("doc/HELP") },
                onLicenses = { navController.navigate("doc/NOTICES") },
                onBack = { navController.popBackStack() },
                storageInfo = "Storage: encrypted SQLCipher DB + .svblob blobs",
                nativeInfo = services.nativeSummary(),
            )
        }

        composable(
            route = NavRoutes.CALL_PATTERN,
            arguments = listOf(navArgument("conversationIdHex") { type = NavType.StringType }),
        ) { entry ->
            val hex = entry.arguments?.getString("conversationIdHex") ?: ""
            val callVm = remember(hex, lockState) { services.callVm(hex) }
            CallScreen(vm = callVm, onBack = { navController.popBackStack() })
        }

        composable(NavRoutes.BACKUP) {
            BackupScreen(
                onBack = { navController.popBackStack() },
                onCreateBackup = { uri, pass -> services.createBackupToUri(uri, pass) },
                onRestoreBackup = { uri, pass -> services.restoreBackupFromUri(uri, pass) },
                onExportRecoveryKit = { uri, pass -> services.exportRecoveryKitToUri(uri, pass) },
            )
        }

        composable("doc/HELP") {
            AssetDocumentScreen("Offline help guide", "offline/01-invites-and-sas.md") { navController.popBackStack() }
        }
        composable("doc/NOTICES") {
            AssetDocumentScreen("Third-party notices & licenses", "legal/THIRD_PARTY_NOTICES.md") { navController.popBackStack() }
        }
    }
}

@Composable
private fun LockedPlaceholder(onUnlock: () -> Unit) {
    Box(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg), contentAlignment = androidx.compose.ui.Alignment.Center) {
        SquareButton("Database locked — unlock", onClick = onUnlock)
    }
}
