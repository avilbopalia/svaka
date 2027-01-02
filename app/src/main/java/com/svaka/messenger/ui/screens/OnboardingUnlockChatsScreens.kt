package com.svaka.messenger.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.automirrored.outlined.Chat
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.GroupAdd
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.Groups
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.media3.common.util.UnstableApi
import androidx.paging.compose.collectAsLazyPagingItems
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.ui.NavRoutes
import com.svaka.messenger.ui.components.FlatPanel
import com.svaka.messenger.ui.components.GraphiteIconButton
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.HairlineRow
import com.svaka.messenger.ui.components.MonospaceText
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.components.StatusChip
import com.svaka.messenger.ui.components.StatusLevel
import com.svaka.messenger.ui.components.svakaTextFieldColors
import com.svaka.messenger.ui.findActivity
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.viewmodel.ConversationUiAction
import com.svaka.messenger.ui.viewmodel.ConversationViewModel
import com.svaka.messenger.ui.viewmodel.OnboardingViewModel
import com.svaka.messenger.vault.media.VaultDataSourceRegistry
import com.svaka.messenger.vault.media.VaultDecryptingDataSource
import com.svaka.messenger.vault.media.VoiceNoteRecorder
import kotlinx.coroutines.delay

@Composable
private fun graphiteTextColors() = svakaTextFieldColors()

@Composable
private fun HeroBadge(icon: androidx.compose.ui.graphics.vector.ImageVector, contentDescription: String? = null) {
    Box(
        modifier = Modifier
            .size(84.dp)
            .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f), CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = contentDescription, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(40.dp))
    }
}

@Composable
private fun BenefitRow(icon: androidx.compose.ui.graphics.vector.ImageVector, text: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .background(MaterialTheme.colorScheme.surfaceVariant, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(12.dp))
        Text(text, color = MaterialTheme.colorScheme.onSurface, fontSize = 15.sp)
    }
}

@Composable
fun OnboardingScreen(
    vm: OnboardingViewModel,
    onNavigate: (String) -> Unit,
    onOpenScan: () -> Unit,
    onRequestBiometric: (title: String, callback: (Boolean) -> Unit) -> Unit,
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    var choiceMade by remember { mutableStateOf(false) }
    var passphrase by remember { mutableStateOf("") }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            if (state.genesisFingerprint != null) {
                Spacer(Modifier.height(24.dp))
                HeroBadge(Icons.Filled.VerifiedUser)
                Spacer(Modifier.height(16.dp))
                Text("Family created", color = MaterialTheme.colorScheme.onSurface, fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Text(
                    "Write down this family code or compare it with your family in person. It confirms you all joined the same family.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 14.sp,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(20.dp))
                FlatPanel(modifier = Modifier.fillMaxWidth(), borderColor = GraphiteColors.Verified) {
                    MonospaceText(state.genesisFingerprint!!, color = MaterialTheme.colorScheme.onSurface)
                }
                Spacer(Modifier.height(24.dp))
                SquareButton(
                    "Continue",
                    onClick = { onNavigate(NavRoutes.UNLOCK) },
                    style = SquareButtonStyle.Accent,
                    icon = Icons.AutoMirrored.Filled.ArrowForward,
                    modifier = Modifier.fillMaxWidth(),
                )
                return@Column
            }

            if (!choiceMade) {
                Spacer(Modifier.height(24.dp))
                HeroBadge(Icons.Filled.Lock)
                Spacer(Modifier.height(16.dp))
                Text("SVAKA", color = MaterialTheme.colorScheme.onSurface, fontSize = 32.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(4.dp))
                Text("Private family messenger", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp)
                Text(
                    "No account. No server of ours.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 14.sp,
                )
                Spacer(Modifier.height(28.dp))
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    BenefitRow(Icons.Filled.Lock, "No account or phone number needed")
                    BenefitRow(Icons.Filled.Groups, "Only your family can connect")
                    BenefitRow(Icons.Filled.Key, "Works offline — even in airplane mode")
                }
                Spacer(Modifier.height(32.dp))
                Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    SquareButton(
                        "Create family",
                        onClick = { choiceMade = true },
                        style = SquareButtonStyle.Accent,
                        icon = Icons.Filled.GroupAdd,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    SquareButton(
                        "Scan invite",
                        onClick = onOpenScan,
                        icon = Icons.Filled.QrCodeScanner,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    SquareButton(
                        "Restore backup",
                        onClick = { onNavigate(NavRoutes.BACKUP) },
                        icon = Icons.Filled.Restore,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    SquareButton(
                        "Admin recovery",
                        onClick = { onNavigate("admin_recovery") },
                        icon = Icons.Filled.AdminPanelSettings,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Spacer(Modifier.height(20.dp))
                Text(
                    "Messages, files and calls stay encrypted between your family's phones.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center,
                )
                return@Column
            }

            Spacer(Modifier.height(12.dp))
            Text(
                "Create your family",
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 24.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "This phone becomes the first admin phone. Nothing leaves your phone.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 14.sp,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(20.dp))
            OutlinedTextField(
                value = state.familyLabel,
                onValueChange = vm::updateLabel,
                label = { Text("Family name") },
                singleLine = true,
                shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
                colors = graphiteTextColors(),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = state.adminDisplayName,
                onValueChange = vm::updateDisplayName,
                label = { Text("Your name") },
                singleLine = true,
                shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
                colors = graphiteTextColors(),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it.take(256) },
                label = { Text("Recovery passphrase (12+ characters)") },
                supportingText = { Text("Use this if you lose your phone or fingerprint.") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
                colors = graphiteTextColors(),
                modifier = Modifier.fillMaxWidth(),
            )
            state.error?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = MaterialTheme.colorScheme.error, fontSize = 13.sp, modifier = Modifier.fillMaxWidth())
            }
            Spacer(Modifier.height(20.dp))
            SquareButton(
                text = if (state.busy) "Creating…" else "Create family",
                onClick = {
                    val bytes = passphrase.toByteArray(Charsets.UTF_8)
                    onRequestBiometric("Confirm family creation") { ok -> vm.createAfterBiometric(ok, bytes) }
                },
                enabled = !state.busy,
                style = SquareButtonStyle.Accent,
                icon = Icons.Filled.Fingerprint,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            SquareButton(
                text = "Back",
                onClick = { choiceMade = false },
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            Text(
                "Works without internet. Your keys stay in this phone's secure hardware.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
fun GenesisSetupScreen(genesisFingerprint: String, onDone: () -> Unit) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Family set up") },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            FlatPanel(modifier = Modifier.fillMaxWidth(), borderColor = GraphiteColors.Verified) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = GraphiteColors.Verified)
                    Spacer(Modifier.width(8.dp))
                    Text("Family code", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                }
                Spacer(Modifier.height(8.dp))
                MonospaceText(genesisFingerprint, color = MaterialTheme.colorScheme.onSurface)
                Spacer(Modifier.height(8.dp))
                Text(
                    "Compare this code with your family in person before you start using the family.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                )
            }
            Spacer(Modifier.height(20.dp))
            Text("Next steps", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(8.dp))
            Text(
                "1. Export a Recovery Kit and keep it somewhere safe offline.\n2. Invite family members with a QR code in person and compare the six words shown on both phones.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 14.sp,
            )
            Spacer(Modifier.height(24.dp))
            SquareButton(
                "Go to chats",
                onClick = onDone,
                style = SquareButtonStyle.Accent,
                icon = Icons.AutoMirrored.Filled.ArrowForward,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
fun UnlockScreen(
    vm: com.svaka.messenger.ui.viewmodel.UnlockViewModel,
    onRequestBiometric: (title: String, callback: (Boolean) -> Unit) -> Unit,
    onUnlocked: () -> Unit,
) {
    val lockState by vm.lockState.collectAsStateWithLifecycle()
    val state by vm.uiState.collectAsStateWithLifecycle()
    LaunchedEffect(lockState) {
        if (lockState == AppLockState.FULLY_UNLOCKED) onUnlocked()
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(Modifier.height(32.dp))
            HeroBadge(Icons.Filled.Lock)
            Spacer(Modifier.height(16.dp))
            Text("SVAKA locked", color = MaterialTheme.colorScheme.onSurface, fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(4.dp))
            Text(
                "Confirm it's you to continue.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 14.sp,
            )
            Spacer(Modifier.height(32.dp))
            SquareButton(
                text = "Unlock with biometrics",
                onClick = { onRequestBiometric("Unlock SVAKA") { ok -> if (ok) vm.unlockWithBiometric() } },
                style = SquareButtonStyle.Accent,
                icon = Icons.Filled.Fingerprint,
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            SquareButton(
                "Use recovery passphrase",
                onClick = vm::togglePassphrase,
                icon = Icons.Filled.Key,
                modifier = Modifier.fillMaxWidth(),
            )
            if (state.showPassphraseField) {
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = state.passphraseInput,
                    onValueChange = vm::updatePassphrase,
                    label = { Text("Recovery passphrase") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
                    colors = graphiteTextColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                SquareButton(
                    "Unlock",
                    onClick = vm::submitPassphrase,
                    enabled = !state.busy,
                    style = SquareButtonStyle.Accent,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            state.error?.let {
                Spacer(Modifier.height(12.dp))
                Text(it, color = MaterialTheme.colorScheme.error, fontSize = 13.sp)
            }
            Spacer(Modifier.height(32.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(Modifier.height(16.dp))
            SquareButton(
                "Lock now and clear keys",
                onClick = vm::panicLock,
                style = SquareButtonStyle.Destructive,
                icon = Icons.Filled.Lock,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(6.dp))
            Text(
                "Use this if you need to lock SVAKA immediately.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
fun ChatsScreen(
    vm: com.svaka.messenger.ui.viewmodel.ChatsViewModel,
    onOpenConversation: (String) -> Unit,
    onNavigateTab: (String) -> Unit,
    onInvite: () -> Unit,
    onScan: () -> Unit,
    onPanicLock: () -> Unit,
    onSettings: () -> Unit,
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val layoutDirection = LocalLayoutDirection.current
    var menuOpen by remember { mutableStateOf(false) }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            GraphiteTopBar(title = "Chats") {
                Box {
                    GraphiteIconButton(Icons.Filled.MoreVert, "More options", { menuOpen = true })
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text("Sync now") },
                            leadingIcon = { Icon(Icons.Filled.Sync, contentDescription = null) },
                            enabled = !state.isSyncInProgress,
                            onClick = {
                                menuOpen = false
                                vm.syncNow()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Scan invite") },
                            leadingIcon = { Icon(Icons.Filled.QrCodeScanner, contentDescription = null) },
                            onClick = {
                                menuOpen = false
                                onScan()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Settings") },
                            leadingIcon = { Icon(Icons.Filled.Settings, contentDescription = null) },
                            onClick = {
                                menuOpen = false
                                onSettings()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Lock now") },
                            leadingIcon = { Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
                            onClick = {
                                menuOpen = false
                                onPanicLock()
                            },
                        )
                    }
                }
            }
        },
        bottomBar = { MainBottomTabs(current = "chats", onSelect = onNavigateTab) },
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = onInvite,
                icon = { Icon(Icons.Filled.PersonAdd, contentDescription = null) },
                text = { Text("Invite") },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    top = innerPadding.calculateTopPadding(),
                    start = innerPadding.calculateStartPadding(layoutDirection),
                    end = innerPadding.calculateEndPadding(layoutDirection),
                    bottom = innerPadding.calculateBottomPadding(),
                ),
        ) {
            OutlinedTextField(
                value = state.searchQuery,
                onValueChange = vm::onSearch,
                placeholder = { Text("Search messages", color = MaterialTheme.colorScheme.onSurfaceVariant) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant) },
                singleLine = true,
                shape = androidx.compose.foundation.shape.RoundedCornerShape(26.dp),
                colors = graphiteTextColors(),
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            )
            if (state.syncStatusLabel.isNotBlank()) {
                Text(
                    state.syncStatusLabel,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
                )
            }
            LazyColumn(modifier = Modifier.weight(1f)) {
                val list = if (state.searchQuery.isBlank()) state.rows else state.searchResults
                if (list.isEmpty()) {
                    item {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(32.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Icon(
                                Icons.AutoMirrored.Filled.Chat,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(48.dp),
                            )
                            Spacer(Modifier.height(12.dp))
                            Text("No conversations yet", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Invite your family to start chatting.",
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontSize = 14.sp,
                                textAlign = TextAlign.Center,
                            )
                        }
                    }
                }
                items(list, key = { it.conversationIdHex }) { row ->
                    HairlineRow(onClick = { onOpenConversation(row.conversationIdHex) }) {
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.16f), CircleShape),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                row.title.take(1).uppercase(),
                                color = MaterialTheme.colorScheme.primary,
                                fontSize = 18.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(row.title, color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(row.subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        if (row.unreadCount > 0) StatusChip("${row.unreadCount}", StatusLevel.VERIFIED)
                    }
                }
                item { Spacer(Modifier.height(88.dp)) }
            }
        }
    }
}

@OptIn(UnstableApi::class)
@Composable
fun ConversationScreen(
    vm: ConversationViewModel,
    onBack: () -> Unit,
    onGroupInfo: () -> Unit,
    onAttachUri: (Uri) -> Unit = {},
    onVoiceRecorded: (java.io.File, Long) -> Unit = { _, _ -> },
    onCall: () -> Unit = {},
    onBackfill: () -> Unit = {},
    openPlaintextForBlob: (String) -> java.io.InputStream? = { null },
    mediaRegistry: VaultDataSourceRegistry? = null,
    onOpenImage: (String) -> Unit = {},
    importErrorMessage: String? = null,
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val paging = vm.pagingItems.collectAsLazyPagingItems()
    val recorderContext = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val activity = remember(recorderContext) { recorderContext.findActivity() }
    val layoutDirection = LocalLayoutDirection.current
    val voiceRecorder = remember(recorderContext) { VoiceNoteRecorder(recorderContext) }
    var recording by remember { mutableStateOf(false) }
    var recordingSeconds by remember { mutableLongStateOf(0L) }
    var voiceError by remember { mutableStateOf<String?>(null) }
    var showMicRationale by remember { mutableStateOf(false) }
    var micPermanentlyDenied by remember { mutableStateOf(false) }

    DisposableEffect(voiceRecorder) {
        onDispose { voiceRecorder.cancel() }
    }
    // Voice-note playback streams decrypted audio in RAM via VaultDecryptingDataSource;
    // no plaintext temp file is ever created. Released when leaving the conversation.
    var playingBlobId by remember { mutableStateOf<String?>(null) }
    var playbackSpeed by remember { mutableFloatStateOf(1f) }
    val voicePlayer = remember(recorderContext, mediaRegistry) {
        androidx.media3.exoplayer.ExoPlayer.Builder(recorderContext)
            .setAudioAttributes(
                androidx.media3.common.AudioAttributes.Builder()
                    .setUsage(androidx.media3.common.C.USAGE_MEDIA)
                    .setContentType(androidx.media3.common.C.AUDIO_CONTENT_TYPE_SPEECH)
                    .build(),
                true,
            )
            .setMediaSourceFactory(
                androidx.media3.exoplayer.source.DefaultMediaSourceFactory(
                    VaultDecryptingDataSource.factoryFor(
                        openPlaintext = { blobId ->
                            openPlaintextForBlob(blobId) ?: throw java.io.IOException("vault locked or blob unavailable")
                        },
                        registry = mediaRegistry,
                    ),
                ),
            ).build()
    }
    DisposableEffect(voicePlayer) {
        onDispose {
            voicePlayer.release()
            mediaRegistry?.closeAllOnLock()
        }
    }
    DisposableEffect(lifecycleOwner, voicePlayer) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && voicePlayer.isPlaying) {
                voicePlayer.pause()
                playingBlobId = null
            } else if (event == Lifecycle.Event.ON_RESUME) {
                if (ContextCompat.checkSelfPermission(recorderContext, Manifest.permission.RECORD_AUDIO) ==
                    PackageManager.PERMISSION_GRANTED
                ) {
                    micPermanentlyDenied = false
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    fun toggleVoicePlayback(blobId: String, mime: String?) {
        if (playingBlobId == blobId && voicePlayer.isPlaying) {
            voicePlayer.pause()
            playingBlobId = null
            return
        }
        val item = androidx.media3.common.MediaItem.Builder()
            .setUri("svakavault://blob/$blobId")
            .setMimeType(mime ?: "audio/mp4")
            .build()
        voicePlayer.setMediaItem(item)
        voicePlayer.prepare()
        voicePlayer.play()
        playingBlobId = blobId
    }
    LaunchedEffect(recording) {
        while (recording) {
            delay(1_000L)
            recordingSeconds++
        }
    }

    fun toggleVoiceRecording() {
        if (recording) {
            if (voiceRecorder.elapsedMs() < 1_000L) {
                voiceRecorder.cancel()
                recording = false
                recordingSeconds = 0L
                voiceError = "Hold or record at least 1 second for a voice note"
                return
            }
            try {
                val recorded = voiceRecorder.stop()
                recording = false
                recordingSeconds = 0L
                voiceError = null
                onVoiceRecorded(recorded.file, recorded.durationMs)
            } catch (e: Exception) {
                voiceRecorder.cancel()
                voiceError = "Voice note failed: ${e.message?.take(70)}"
                recording = false
                recordingSeconds = 0L
            }
        } else {
            try {
                voiceRecorder.start()
                recording = true
                recordingSeconds = 0L
                voiceError = null
                micPermanentlyDenied = false
            } catch (e: Exception) {
                voiceRecorder.cancel()
                voiceError = "Could not start microphone: ${e.message?.take(70)}"
            }
        }
    }
    val micPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            micPermanentlyDenied = false
            toggleVoiceRecording()
        } else {
            val shouldRationale = activity != null &&
                ActivityCompat.shouldShowRequestPermissionRationale(activity, Manifest.permission.RECORD_AUDIO)
            micPermanentlyDenied = !shouldRationale
            voiceError = if (micPermanentlyDenied) {
                "Microphone permission permanently denied — open App Settings to record voice notes"
            } else {
                "Microphone permission denied — voice notes unavailable"
            }
        }
    }

    fun startRecordingWithPermissionCheck() {
        val perm = Manifest.permission.RECORD_AUDIO
        when {
            ContextCompat.checkSelfPermission(recorderContext, perm) == PackageManager.PERMISSION_GRANTED -> {
                toggleVoiceRecording()
            }
            activity != null && ActivityCompat.shouldShowRequestPermissionRationale(activity, perm) -> {
                showMicRationale = true
            }
            else -> {
                micPermissionLauncher.launch(perm)
            }
        }
    }

    if (showMicRationale) {
        AlertDialog(
            onDismissRequest = { showMicRationale = false },
            title = { Text("Microphone permission required") },
            text = { Text("SVAKA needs microphone access only when you tap Voice note to record encrypted audio.") },
            confirmButton = {
                SquareButton(
                    "Continue",
                    onClick = {
                        showMicRationale = false
                        micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                    },
                    style = SquareButtonStyle.Accent,
                )
            },
            dismissButton = {
                SquareButton("Cancel", onClick = { showMicRationale = false })
            },
        )
    }

    val attachLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(onAttachUri)
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            GraphiteTopBar(title = state.title, onBack = onBack) {
                GraphiteIconButton(Icons.Filled.Call, "Call", onCall)
                GraphiteIconButton(Icons.Filled.History, "Share chat history", onBackfill)
                GraphiteIconButton(Icons.Filled.Info, "Conversation info", onGroupInfo)
            }
        },
        bottomBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.background)
                    .windowInsetsPadding(
                        WindowInsets.navigationBars.union(WindowInsets.displayCutout)
                            .only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal),
                    )
                    .imePadding(),
            ) {
                state.syncErrorMessage?.let {
                    Text(it, color = GraphiteColors.Warning, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp))
                }
                importErrorMessage?.let {
                    Text(it, color = GraphiteColors.Danger, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp))
                }
                voiceError?.let { err ->
                    Column(modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)) {
                        Text(err, color = GraphiteColors.Warning, fontSize = 12.sp)
                        if (micPermanentlyDenied) {
                            Spacer(Modifier.height(4.dp))
                            SquareButton(
                                "Open App Settings",
                                onClick = {
                                    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                        data = Uri.fromParts("package", recorderContext.packageName, null)
                                    }
                                    recorderContext.startActivity(intent)
                                },
                                style = SquareButtonStyle.Accent,
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.Bottom,
                ) {
                    GraphiteIconButton(Icons.Filled.AttachFile, "Attach file", { attachLauncher.launch(arrayOf("*/*")) })
                    OutlinedTextField(
                        value = state.composerText,
                        onValueChange = { vm.onAction(ConversationUiAction.UpdateComposer(it)) },
                        placeholder = { Text("Message", color = MaterialTheme.colorScheme.onSurfaceVariant) },
                        shape = androidx.compose.foundation.shape.RoundedCornerShape(24.dp),
                        modifier = Modifier.weight(1f),
                        colors = graphiteTextColors(),
                        maxLines = 4,
                    )
                    if (recording || state.composerText.isBlank()) {
                        GraphiteIconButton(
                            icon = if (recording) Icons.Filled.Stop else Icons.Filled.Mic,
                            contentDescription = if (recording) "Stop recording" else "Record voice note",
                            onClick = {
                                if (recording) toggleVoiceRecording() else startRecordingWithPermissionCheck()
                            },
                            tint = if (recording) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                        )
                    } else {
                        GraphiteIconButton(
                            Icons.AutoMirrored.Filled.Send,
                            "Send",
                            { vm.onAction(ConversationUiAction.SendText) },
                            tint = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    top = innerPadding.calculateTopPadding(),
                    start = innerPadding.calculateStartPadding(layoutDirection),
                    end = innerPadding.calculateEndPadding(layoutDirection),
                ),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(state.connectionLabel, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, modifier = Modifier.weight(1f))
                if (state.disappearingSec > 0) StatusChip("TTL ${state.disappearingSec}s", StatusLevel.WARNING)
            }
            if (state.showKeyChangeBanner) {
                FlatPanel(borderColor = GraphiteColors.Warning, modifier = Modifier.fillMaxWidth().padding(8.dp)) {
                    Text("Safety number changed — verify keys before trusting new device.", color = GraphiteColors.Warning, fontSize = 13.sp)
                    Spacer(Modifier.height(6.dp))
                    SquareButton(
                        "I verified — acknowledge",
                        onClick = { vm.onAction(ConversationUiAction.AcknowledgeSafetyBanner("user-confirmed")) },
                        style = SquareButtonStyle.Plain,
                    )
                }
            }
            LazyColumn(
                modifier = Modifier.weight(1f).padding(horizontal = 8.dp),
                contentPadding = PaddingValues(bottom = innerPadding.calculateBottomPadding()),
                reverseLayout = true,
            ) {
                items(paging.itemCount) { index ->
                    val item = paging[index]
                    if (item != null) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            horizontalAlignment = if (item.isOutgoing) Alignment.End else Alignment.Start,
                        ) {
                            val bubbleText = if (item.isOutgoing) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurface
                            FlatPanel(
                                borderColor = Color.Transparent,
                                backgroundColor = if (item.isOutgoing) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.widthIn(max = 300.dp),
                            ) {
                                Text(
                                    if (item.isOutgoing) "You" else item.senderName,
                                    color = if (item.isOutgoing) MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.75f) else MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontSize = 11.sp,
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    if (item.deleted) {
                                        "Message deleted (best-effort on synced devices)"
                                    } else {
                                        item.text ?: item.attachmentName ?: "Attachment"
                                    },
                                    color = bubbleText,
                                    fontSize = 16.sp,
                                )
                                if (!item.deleted && item.kind == 4 && item.blobId != null) {
                                    Spacer(Modifier.height(4.dp))
                                    val secs = (item.voiceDurationMs ?: 0L) / 1000
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        val isThisPlaying = playingBlobId == item.blobId && voicePlayer.isPlaying
                                        SquareButton(
                                            text = "Voice note (${secs}s)",
                                            onClick = { toggleVoicePlayback(item.blobId, item.attachmentMime) },
                                            icon = if (isThisPlaying) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                                            modifier = Modifier.weight(1f),
                                        )
                                        SquareButton(
                                            "${playbackSpeed}x",
                                            onClick = {
                                                val options = listOf(1f, 1.25f, 1.5f, 2f)
                                                val next = options[(options.indexOf(playbackSpeed) + 1) % options.size]
                                                playbackSpeed = next
                                                voicePlayer.setPlaybackSpeed(next)
                                            },
                                        )
                                    }
                                }
                                if (!item.deleted && item.blobId != null && item.attachmentMime?.startsWith("image/") == true) {
                                    Spacer(Modifier.height(4.dp))
                                    SquareButton(
                                        "View photo",
                                        onClick = { onOpenImage(item.blobId) },
                                        icon = Icons.Filled.Image,
                                    )
                                }
                                if (item.isOutgoing && item.deliveryLabel.isNotEmpty()) {
                                    Text(item.deliveryLabel, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun MainBottomTabs(
    current: String,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val items = listOf(
        Triple("chats", "Chats", Pair(Icons.AutoMirrored.Filled.Chat, Icons.AutoMirrored.Outlined.Chat)),
        Triple("vault", "Vault", Pair(Icons.Filled.Lock, Icons.Outlined.Lock)),
        Triple("family", "Family", Pair(Icons.Filled.Groups, Icons.Outlined.Groups)),
        Triple("security_center", "Security", Pair(Icons.Filled.VerifiedUser, Icons.Outlined.VerifiedUser)),
    )
    NavigationBar(modifier = modifier.fillMaxWidth(), containerColor = MaterialTheme.colorScheme.surface) {
        items.forEach { (route, label, icons) ->
            val active = current == route
            NavigationBarItem(
                selected = active,
                onClick = { onSelect(route) },
                icon = {
                    Icon(
                        if (active) icons.first else icons.second,
                        contentDescription = null,
                        modifier = Modifier.size(24.dp),
                    )
                },
                label = { Text(label, maxLines = 1) },
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    selectedTextColor = MaterialTheme.colorScheme.onSurface,
                    indicatorColor = MaterialTheme.colorScheme.secondaryContainer,
                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                ),
            )
        }
    }
}
