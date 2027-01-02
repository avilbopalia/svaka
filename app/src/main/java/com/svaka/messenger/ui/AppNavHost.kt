package com.svaka.messenger.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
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
import com.svaka.messenger.ui.screens.AdminRecoveryScreen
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
import com.svaka.messenger.ui.screens.UsbSyncScreen
import com.svaka.messenger.ui.screens.VaultFolderScreen
import com.svaka.messenger.ui.screens.VaultItemScreen
import com.svaka.messenger.ui.screens.VaultScreen
import com.svaka.messenger.ui.screens.ViewerScreen
import com.svaka.messenger.wire.bytes
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val ROUTE_OFFLINE_SYNC = "offline_sync"
private const val ROUTE_ADMIN_RECOVERY = "admin_recovery"

@Composable
fun AppNavHost(
    services: AppServices,
    navController: NavHostController = rememberNavController(),
    startDestination: String? = null,
    externalRoute: String? = null,
    onExternalRouteConsumed: () -> Unit = {},
) {
    val lockState by services.lockController.state.collectAsStateWithLifecycle()
    val backStack by navController.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route

    SecureFlagEffect(currentRoute = currentRoute)

    // Route guard: STARTUP/STRICT always land on unlock; Standard-mode Panic/User/Key-invalidated
    // (and a fresh process that starts VAULT_LOCKED) also require unlock before any DB screen.
    val reasonRequiresUnlock = services.lockController.lastLockReason == null ||
        services.lockController.lastLockReason == com.svaka.messenger.security.lock.LockReason.PANIC ||
        services.lockController.lastLockReason == com.svaka.messenger.security.lock.LockReason.USER ||
        services.lockController.lastLockReason == com.svaka.messenger.security.lock.LockReason.KEY_INVALIDATED ||
        services.lockController.lastLockReason == com.svaka.messenger.security.lock.LockReason.STRICT_SWITCH
    val requiresUnlock = lockState == AppLockState.STARTUP_LOCKED ||
        lockState == AppLockState.STRICT_LOCKED ||
        (lockState == AppLockState.VAULT_LOCKED && reasonRequiresUnlock)
    LaunchedEffect(lockState) {
        if (requiresUnlock) {
            if (currentRoute != null && currentRoute != NavRoutes.UNLOCK && currentRoute != NavRoutes.ONBOARDING) {
                navController.navigate(NavRoutes.UNLOCK) {
                    popUpTo(navController.graph.id) { inclusive = true }
                    launchSingleTop = true
                }
            }
        }
    }

    // Consume external notification/shortcut route only after unlock & allowlist validation.
    LaunchedEffect(externalRoute, lockState, currentRoute) {
        val route = externalRoute ?: return@LaunchedEffect
        if (lockState == AppLockState.STARTUP_LOCKED || lockState == AppLockState.STRICT_LOCKED) {
            return@LaunchedEffect
        }
        if (currentRoute == null || currentRoute == NavRoutes.UNLOCK) {
            return@LaunchedEffect
        }
        if (!services.isFamilyInitialized() &&
            route != NavRoutes.ONBOARDING &&
            route != NavRoutes.BACKUP &&
            route != ROUTE_ADMIN_RECOVERY
        ) {
            onExternalRouteConsumed()
            return@LaunchedEffect
        }
        if (isAllowedExternalRoute(route)) {
            navController.navigate(route) { launchSingleTop = true }
        }
        onExternalRouteConsumed()
    }

    val startRoute = startDestination ?: services.initialRoute()

    // Shared ViewModels surviving route transitions (invite flow shares state between QR and SAS screens).
    val inviteVm = remember { services.inviteVm() }
    val unlockVm = remember { services.unlockVm() }
    val settingsVm = remember { services.settingsVm() }
    val bridge = services.enrollmentBridge
    val bridgeStatus by bridge.statusText.collectAsStateWithLifecycle()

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

    // Vault-requiring actions run behind a picker or after the app was backgrounded: ask for
    // biometrics again when the vault is no longer fully unlocked, then continue the action.
    val unlockThen: (String, () -> Unit, () -> Unit) -> Unit = { title, onReady, onCancelled ->
        if (services.lockController.state.value == AppLockState.FULLY_UNLOCKED) {
            onReady()
        } else {
            activityBiometric(title) { ok ->
                if (ok) {
                    services.lockController.unlockSucceeded(com.svaka.messenger.security.lock.UnlockScope.FULL)
                    onReady()
                } else {
                    onCancelled()
                }
            }
        }
    }

    NavHost(
        navController = navController,
        startDestination = startRoute,
        modifier = Modifier.background(MaterialTheme.colorScheme.background),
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

        composable(ROUTE_ADMIN_RECOVERY) {
            AdminRecoveryScreen(
                onBack = { navController.popBackStack() },
                onOpenBackup = { navController.navigate(NavRoutes.BACKUP) },
                onOpenScan = { navController.navigate(NavRoutes.INVITE_SCAN) },
                onImportKitCode = { code, pass -> services.importRecoveryKitCode(code, pass) },
                onImportKitUri = { uri, pass -> services.importRecoveryKitFromUri(uri, pass) },
                unlockThen = unlockThen,
            )
        }

        composable(NavRoutes.GENESIS_SETUP) {
            val fp = navController.previousBackStackEntry?.savedStateHandle?.get<String>("genesisFp") ?: ""
            GenesisSetupScreen(
                genesisFingerprint = fp,
                onDone = { navController.navigate(NavRoutes.CHATS) { popUpTo(NavRoutes.GENESIS_SETUP) { inclusive = true } } },
            )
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
                vm = vm,
                onOpenConversation = { hex -> navController.navigate(NavRoutes.conversation(hex)) },
                onNavigateTab = { route -> navController.navigate(route) { launchSingleTop = true } },
                onInvite = { navController.navigate(NavRoutes.INVITE_CREATE) },
                onScan = { navController.navigate(NavRoutes.INVITE_SCAN) },
                onPanicLock = {
                    services.lockController.panicLock()
                    navController.navigate(NavRoutes.UNLOCK) { launchSingleTop = true }
                },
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
                val convScope = rememberCoroutineScope()
                var importError by remember(hex) { mutableStateOf<String?>(null) }
                val convKind = remember(hex, lockState) { services.conversationKindHex(hex) }
                val convUi by convVm.uiState.collectAsStateWithLifecycle()
                val resolvedConvKind = convKind ?: convUi.conversationKind
                ConversationScreen(
                    vm = convVm,
                    onBack = { navController.popBackStack() },
                    onGroupInfo = { navController.navigate(NavRoutes.groupInfo(hex)) },
                    onAttachUri = { uri ->
                        importError = null
                        unlockThen(
                            "Unlock to attach files",
                            {
                                convScope.launch {
                                    services.importAttachmentFromUri(hex, uri).onFailure { e ->
                                        importError = "Attachment failed: ${e.message?.take(100) ?: "unknown error"}"
                                    }
                                }
                            },
                            { importError = "Unlock cancelled — file was not attached." },
                        )
                    },
                    onVoiceRecorded = { file, durationMs ->
                        importError = null
                        unlockThen(
                            "Unlock to send voice notes",
                            {
                                convScope.launch {
                                    services.importVoiceNoteFile(hex, file, durationMs).onFailure { e ->
                                        importError = "Voice note failed: ${e.message?.take(100) ?: "unknown error"}"
                                    }
                                }
                            },
                            { importError = "Unlock cancelled — voice note was not sent." },
                        )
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
                    importErrorMessage = importError,
                    conversationKind = resolvedConvKind,
                    onLookupVaultCopies = { blobId -> services.vaultScopesForAttachment(blobId) },
                    onSaveToVault = { blobId, scopeType, overwrite, done ->
                        val expandingScope = resolvedConvKind != 1 &&
                            scopeType == com.svaka.messenger.ui.viewmodel.VaultUiState.SCOPE_FAMILY
                        val runSave: () -> Unit = {
                            convScope.launch {
                                val result = services.saveChatAttachmentToVault(blobId, scopeType, overwrite)
                                done(result)
                            }
                            Unit
                        }
                        if (expandingScope) {
                            if (services.lockController.state.value == AppLockState.FULLY_UNLOCKED) {
                                activityBiometric("Share with Family Vault") { ok ->
                                    if (ok) {
                                        runSave()
                                    } else {
                                        done(Result.failure(IllegalStateException("Confirmation cancelled — file was not saved")))
                                    }
                                }
                            } else {
                                unlockThen("Unlock to save to Vault", runSave) {
                                    done(Result.failure(IllegalStateException("Unlock cancelled — file was not saved")))
                                }
                            }
                        } else {
                            unlockThen("Unlock to save to Vault", runSave) {
                                done(Result.failure(IllegalStateException("Unlock cancelled — file was not saved")))
                            }
                        }
                    },
                )
            }
        }

        composable(
            route = NavRoutes.GROUP_INFO_PATTERN,
            arguments = listOf(navArgument("conversationIdHex") { type = NavType.StringType }),
        ) { entry ->
            val hex = entry.arguments?.getString("conversationIdHex") ?: ""
            var safetyDisplay by remember(hex, lockState) { mutableStateOf("Loading safety number…") }
            LaunchedEffect(hex, lockState) {
                safetyDisplay = withContext(Dispatchers.IO) { services.groupSafetyDisplay(hex) }
            }
            GroupInfoScreen(
                conversationIdHex = hex,
                safetyNumberDisplay = safetyDisplay,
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
                    // Never derive the expected genesis hash from the scanned QR itself (that makes
                    // the comparison self-referential). On an already-initialized device, pin it to
                    // the locally stored family genesis hash; on a first device there is no prior
                    // anchor and verification relies on the later SAS comparison.
                    runCatching {
                        val expectedGenesis = if (services.isFamilyInitialized()) services.localGenesisHash() else null
                        QrInvite.decodeAndVerify(
                            bytes,
                            expectedGenesis,
                            System.currentTimeMillis() / 1000L,
                            expectedAdminDeviceId = null,
                        )
                    }.onSuccess { invite ->
                        services.startJoinerBootstrapFromQr(bytes, invite)
                        navController.navigate(NavRoutes.INVITE_SAS)
                    }
                },
                onCancel = { navController.popBackStack() },
            )
        }

        composable(NavRoutes.VAULT) {
            val vm = remember { services.vaultVm() }
            VaultScreen(
                vm = vm,
                onOpenFolder = { scope, folder -> navController.navigate(NavRoutes.vaultFolder(scope, folder)) },
                onOpenItem = { vHex -> navController.navigate(NavRoutes.vaultItem(vHex)) },
                onOpenViewer = { blob -> navController.navigate(NavRoutes.viewer(blob)) },
                onNavigateTab = { route -> navController.navigate(route) { launchSingleTop = true } },
                onUnlockVault = { unlockThen("Unlock vault", {}, {}) },
                loadThumbnail = { blobId -> services.thumbnailCache.get("vault", blobId) },
                unlockThen = unlockThen,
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
            val itemScope = rememberCoroutineScope()
            VaultItemScreen(
                versionIdHex = versionHex,
                onBack = { navController.popBackStack() },
                onOpenViewer = { versionId ->
                    itemScope.launch {
                        val blobId = withContext(Dispatchers.IO) { services.blobIdForVersionHex(versionId) } ?: versionId
                        navController.navigate(NavRoutes.viewer(blobId))
                    }
                },
                onExportFile = { uri -> services.exportVaultVersionToUri(uri, versionHex) },
                unlockThen = unlockThen,
            )
        }

        composable(
            route = NavRoutes.VIEWER_PATTERN,
            arguments = listOf(navArgument("blobIdHex") { type = NavType.StringType }),
        ) { entry ->
            val blobId = entry.arguments?.getString("blobIdHex") ?: ""
            ViewerScreen(
                blobId = blobId,
                lockState = lockState,
                onClose = { navController.popBackStack() },
                openPlaintextForBlob = { services.openPlaintextForBlob(it) },
                thumbnailCache = services.thumbnailCache,
                openPdfViewer = { services.openPdfViewer(it) },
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
            val familyState by familyVm.uiState.collectAsStateWithLifecycle()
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
                statusMessage = familyState.message,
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
                onOfflineSync = { navController.navigate(ROUTE_OFFLINE_SYNC) },
                onOfflineHelp = { navController.navigate("doc/HELP") },
                onLicenses = { navController.navigate("doc/NOTICES") },
                onBack = { navController.popBackStack() },
                storageInfo = "Files and messages are stored encrypted on this phone",
                nativeInfo = "Protected by this phone's secure hardware",
            )
        }

        composable(ROUTE_OFFLINE_SYNC) {
            UsbSyncScreen(
                onBack = { navController.popBackStack() },
                onExportBundle = { uri -> services.exportUsbSyncToUri(uri) },
                onImportBundle = { uri -> services.importUsbSyncFromUri(uri) },
                unlockThen = unlockThen,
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
                unlockThen = unlockThen,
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

private fun isAllowedExternalRoute(route: String): Boolean {
    if (route in setOf(
            NavRoutes.CHATS,
            NavRoutes.SECURITY_CENTER,
            NavRoutes.FAMILY,
            NavRoutes.SETTINGS,
            NavRoutes.VAULT,
            NavRoutes.BACKUP,
            NavRoutes.ONBOARDING,
            ROUTE_ADMIN_RECOVERY,
            ROUTE_OFFLINE_SYNC,
        )
    ) {
        return true
    }
    val convPrefixes = listOf("conversation/", "call/", "group_info/")
    val prefix = convPrefixes.firstOrNull { route.startsWith(it) } ?: return false
    val hex = route.removePrefix(prefix)
    return hex.length in 32..64 && hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
}

@Composable
private fun LockedPlaceholder(onUnlock: () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .safeDrawingPadding(),
        contentAlignment = Alignment.Center,
    ) {
        SquareButton("Database locked — unlock", onClick = onUnlock)
    }
}
