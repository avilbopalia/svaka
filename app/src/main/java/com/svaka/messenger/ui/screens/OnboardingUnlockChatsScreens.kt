package com.svaka.messenger.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Description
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
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.outlined.Groups
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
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
import com.svaka.messenger.ui.theme.GraphiteRadii
import com.svaka.messenger.ui.viewmodel.ConversationUiAction
import com.svaka.messenger.ui.viewmodel.ConversationViewModel
import com.svaka.messenger.ui.viewmodel.OnboardingViewModel
import com.svaka.messenger.ui.viewmodel.UiMessageRow
import com.svaka.messenger.ui.viewmodel.VaultUiState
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
            .size(72.dp)
            .background(MaterialTheme.colorScheme.surface, CircleShape)
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = contentDescription, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(32.dp))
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
                shape = GraphiteRadii.field,
                colors = graphiteTextColors(),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = state.adminDisplayName,
                onValueChange = vm::updateDisplayName,
                label = { Text("Your name") },
                singleLine = true,
                shape = GraphiteRadii.field,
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
                shape = GraphiteRadii.field,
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
                    shape = GraphiteRadii.field,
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
                GraphiteIconButton(Icons.Filled.PersonAdd, "Invite family member", onInvite)
                Box {
                    GraphiteIconButton(Icons.Filled.MoreVert, "More options", { menuOpen = true })
                    DropdownMenu(
                        expanded = menuOpen,
                        onDismissRequest = { menuOpen = false },
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                    ) {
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
                placeholder = { Text("Search messages", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 15.sp) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp)) },
                singleLine = true,
                shape = GraphiteRadii.field,
                colors = graphiteTextColors(),
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
            )
            if (state.syncStatusLabel.isNotBlank()) {
                Text(
                    state.syncStatusLabel,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
                )
            }
            LazyColumn(modifier = Modifier.weight(1f), contentPadding = PaddingValues(top = 4.dp)) {
                val list = if (state.searchQuery.isBlank()) state.rows else state.searchResults
                if (list.isEmpty()) {
                    item {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 64.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Icon(
                                Icons.AutoMirrored.Filled.Chat,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                                modifier = Modifier.size(40.dp),
                            )
                            Spacer(Modifier.height(12.dp))
                            Text("No conversations yet", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Invite your family to start chatting.",
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontSize = 13.sp,
                                textAlign = TextAlign.Center,
                            )
                        }
                    }
                }
                items(list, key = { it.conversationIdHex }) { row ->
                    HairlineRow(onClick = { onOpenConversation(row.conversationIdHex) }, dividerStart = 72.dp) {
                        Box(
                            modifier = Modifier
                                .size(44.dp)
                                .background(MaterialTheme.colorScheme.surfaceVariant, CircleShape),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                row.title.take(1).uppercase(),
                                color = MaterialTheme.colorScheme.primary,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                row.title,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.height(1.dp))
                            Text(
                                row.subtitle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontSize = 13.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (row.unreadCount > 0) {
                            Spacer(Modifier.width(8.dp))
                            StatusChip("${row.unreadCount}", StatusLevel.VERIFIED)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(UnstableApi::class)
@kotlin.OptIn(ExperimentalFoundationApi::class)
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
    conversationKind: Int? = null,
    onLookupVaultCopies: suspend (String) -> List<Int> = { emptyList() },
    onSaveToVault: (String, Int, Boolean, (Result<String>) -> Unit) -> Unit = { _, _, _, done ->
        done(Result.failure(IllegalStateException("Saving to Vault is not available")))
    },
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val resolvedKind = conversationKind ?: state.conversationKind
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
    var actionTarget by remember { mutableStateOf<UiMessageRow?>(null) }
    var saveTarget by remember { mutableStateOf<UiMessageRow?>(null) }
    var saveScope by remember { mutableIntStateOf(VaultUiState.SCOPE_PERSONAL) }
    var vaultCopies by remember { mutableStateOf<List<Int>>(emptyList()) }
    var copiesLoading by remember { mutableStateOf(false) }
    var saveNotice by remember { mutableStateOf<String?>(null) }

    // When the Save-to-Vault dialog opens, check the Vault for the same file (blob id / checksum).
    LaunchedEffect(saveTarget?.blobId) {
        val targetBlobId = saveTarget?.blobId ?: return@LaunchedEffect
        copiesLoading = true
        val copies = runCatching { onLookupVaultCopies(targetBlobId) }.getOrDefault(emptyList())
        vaultCopies = copies
        if (copies.isNotEmpty()) saveScope = copies.first()
        copiesLoading = false
    }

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

    saveTarget?.let { target ->
        val targetScopeName = if (saveScope == VaultUiState.SCOPE_FAMILY) "Family Vault" else "Personal Vault"
        val otherCopies = vaultCopies.filter { it != saveScope }
        val alreadyInTarget = vaultCopies.contains(saveScope)
        val expanding = resolvedKind != 1 && saveScope == VaultUiState.SCOPE_FAMILY
        val confirmLabel = when {
            copiesLoading -> "Checking…"
            alreadyInTarget -> "Overwrite"
            expanding -> "Share with family"
            else -> "Save"
        }
        AlertDialog(
            onDismissRequest = { saveTarget = null },
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            title = { Text(if (alreadyInTarget) "Same file already in Vault" else "Save to Vault") },
            text = {
                Column {
                    Text(
                        "${target.attachmentName ?: "Attachment"} keeps its single encrypted copy — no duplicate storage.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 13.sp,
                    )
                    Spacer(Modifier.height(8.dp))
                    VaultScopeOption(
                        title = "Personal Vault",
                        subtitle = if (vaultCopies.contains(VaultUiState.SCOPE_PERSONAL)) {
                            "Same file checksum found — overwrite existing."
                        } else {
                            "Only your enrolled devices can open it."
                        },
                        selected = saveScope == VaultUiState.SCOPE_PERSONAL,
                        onSelect = { saveScope = VaultUiState.SCOPE_PERSONAL },
                    )
                    VaultScopeOption(
                        title = "Family Vault",
                        subtitle = if (vaultCopies.contains(VaultUiState.SCOPE_FAMILY)) {
                            "Same file checksum found — overwrite existing."
                        } else {
                            "Shared with every family member."
                        },
                        selected = saveScope == VaultUiState.SCOPE_FAMILY,
                        onSelect = { saveScope = VaultUiState.SCOPE_FAMILY },
                    )
                    if (alreadyInTarget) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "The same file (matching checksum) is already in $targetScopeName. Overwrite replaces that entry instead of adding a copy.",
                            color = GraphiteColors.Warning,
                            fontSize = 12.sp,
                        )
                    } else if (otherCopies.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        val otherName = if (otherCopies.first() == VaultUiState.SCOPE_FAMILY) "Family Vault" else "Personal Vault"
                        Text(
                            "Already in $otherName. Saving adds the same file to $targetScopeName.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 12.sp,
                        )
                    }
                    if (expanding) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "This file came from a private chat. Saving it to Family Vault shares it with everyone in your family.",
                            color = GraphiteColors.Warning,
                            fontSize = 12.sp,
                        )
                    }
                }
            },
            confirmButton = {
                val chosenScope = saveScope
                val overwrite = vaultCopies.contains(chosenScope)
                SquareButton(
                    text = confirmLabel,
                    enabled = !copiesLoading,
                    onClick = {
                        val blobId = target.blobId
                        saveTarget = null
                        if (blobId == null) {
                            saveNotice = "Could not save: attachment is not available"
                        } else {
                            saveNotice = "Saving to Vault…"
                            val scopeLabel = if (chosenScope == VaultUiState.SCOPE_FAMILY) "Family Vault" else "Personal Vault"
                            onSaveToVault(blobId, chosenScope, overwrite) { result ->
                                saveNotice = result.fold(
                                    onSuccess = { name ->
                                        if (overwrite) "Overwrote $name in $scopeLabel" else "Saved $name to $scopeLabel"
                                    },
                                    onFailure = { "Not saved: ${it.message?.take(90) ?: "unknown error"}" },
                                )
                            }
                        }
                    },
                    style = SquareButtonStyle.Accent,
                )
            },
            dismissButton = { SquareButton("Cancel", onClick = { saveTarget = null }) },
        )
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
                    Text(it, color = GraphiteColors.Warning, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp))
                }
                importErrorMessage?.let {
                    Text(it, color = GraphiteColors.Danger, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp))
                }
                saveNotice?.let {
                    Text(
                        it,
                        color = if (it.startsWith("Not saved") || it.startsWith("Could not")) GraphiteColors.Danger else GraphiteColors.Verified,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp),
                    )
                }
                voiceError?.let { err ->
                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp)) {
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
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    GraphiteIconButton(
                        Icons.Filled.AttachFile,
                        "Attach file",
                        { attachLauncher.launch(arrayOf("*/*")) },
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = state.composerText,
                        onValueChange = { vm.onAction(ConversationUiAction.UpdateComposer(it)) },
                        placeholder = { Text("Message", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 15.sp) },
                        shape = GraphiteRadii.field,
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
                            tint = if (recording) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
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
            if (state.connectionLabel.isNotBlank() || state.disappearingSec > 0) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        state.connectionLabel,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 11.sp,
                        modifier = Modifier.weight(1f),
                    )
                    if (state.disappearingSec > 0) StatusChip("TTL ${state.disappearingSec}s", StatusLevel.WARNING)
                }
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
                modifier = Modifier.weight(1f).fillMaxWidth(),
                contentPadding = PaddingValues(
                    start = 12.dp,
                    end = 12.dp,
                    top = 6.dp,
                    bottom = innerPadding.calculateBottomPadding() + 6.dp,
                ),
                reverseLayout = true,
            ) {
                if (paging.itemCount == 0) {
                    item {
                        Box(modifier = Modifier.fillParentMaxSize(), contentAlignment = Alignment.Center) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(
                                    Icons.Filled.Lock,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
                                    modifier = Modifier.size(28.dp),
                                )
                                Spacer(Modifier.height(8.dp))
                                Text("Messages are end-to-end encrypted", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                            }
                        }
                    }
                }
                items(paging.itemCount) { index ->
                    val item = paging[index]
                    if (item != null) {
                        val outgoing = item.isOutgoing
                        val bubbleShape = if (outgoing) GraphiteRadii.bubbleOutgoing else GraphiteRadii.bubbleIncoming
                        val bubbleBg = if (outgoing) GraphiteColors.OutgoingBubble else GraphiteColors.IncomingBubble
                        val bubbleBorder = if (outgoing) Color.Transparent else GraphiteColors.BorderSubtle
                        val bodyColor = if (outgoing) GraphiteColors.OnOutgoingBubble else GraphiteColors.TextPrimary
                        val metaColor = if (outgoing) {
                            GraphiteColors.OnOutgoingBubble.copy(alpha = 0.62f)
                        } else {
                            GraphiteColors.TextSecondary
                        }
                        val timeLabel = formatMessageTimestamp(item.timestampMs)
                        val metaLine = buildString {
                            if (item.isOutgoing && item.deliveryLabel.isNotEmpty()) {
                                append(item.deliveryLabel)
                                if (timeLabel.isNotEmpty()) append(" · ")
                            }
                            append(timeLabel)
                        }
                        val hasAttachment = !item.deleted && item.blobId != null
                        val isImage = item.attachmentMime?.startsWith("image/") == true
                        val pendingDelete = state.pendingDeletions[item.msgIdHex]
                        Box(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                            Column(
                                modifier = Modifier.align(if (outgoing) Alignment.CenterEnd else Alignment.CenterStart),
                                horizontalAlignment = if (outgoing) Alignment.End else Alignment.Start,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .clip(bubbleShape)
                                        .combinedClickable(
                                            onClick = { if (pendingDelete == null) actionTarget = item },
                                            onLongClick = { if (pendingDelete == null) actionTarget = item },
                                        ),
                                ) {
                                    Column(
                                        modifier = Modifier
                                            .widthIn(max = 320.dp)
                                            .background(bubbleBg, bubbleShape)
                                            .border(1.dp, bubbleBorder, bubbleShape)
                                            .padding(horizontal = 12.dp, vertical = 7.dp),
                                    ) {
                                        if (!outgoing && !item.deleted) {
                                            Text(
                                                item.senderName,
                                                color = if (outgoing) metaColor else GraphiteColors.Accent.copy(alpha = 0.92f),
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Medium,
                                            )
                                            Spacer(Modifier.height(1.dp))
                                        }
                                        when {
                                            item.deleted -> {
                                                Text(
                                                    "Message deleted",
                                                    color = metaColor,
                                                    fontSize = 14.sp,
                                                    fontStyle = androidx.compose.ui.text.font.FontStyle.Italic,
                                                )
                                            }

                                            item.kind == 4 -> {
                                                if (item.blobId != null) {
                                                    Row(
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                    ) {
                                                        val isPlaying = playingBlobId == item.blobId && voicePlayer.isPlaying
                                                        Box(
                                                            modifier = Modifier
                                                                .size(36.dp)
                                                                .clip(CircleShape)
                                                                .background(
                                                                    if (outgoing) {
                                                                        GraphiteColors.OnOutgoingBubble.copy(alpha = 0.16f)
                                                                    } else {
                                                                        MaterialTheme.colorScheme.surfaceVariant
                                                                    },
                                                                )
                                                                .clickable { toggleVoicePlayback(item.blobId, item.attachmentMime) },
                                                            contentAlignment = Alignment.Center,
                                                        ) {
                                                            Icon(
                                                                if (isPlaying) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                                                                contentDescription = if (isPlaying) "Pause voice note" else "Play voice note",
                                                                tint = bodyColor,
                                                                modifier = Modifier.size(20.dp),
                                                            )
                                                        }
                                                        val totalSec = (item.voiceDurationMs ?: 0L) / 1000
                                                        Text(
                                                            "%d:%02d".format(totalSec / 60, totalSec % 60),
                                                            color = bodyColor,
                                                            fontSize = 14.sp,
                                                        )
                                                        Box(
                                                            modifier = Modifier
                                                                .clip(GraphiteRadii.chip)
                                                                .background(
                                                                    if (outgoing) {
                                                                        GraphiteColors.OnOutgoingBubble.copy(alpha = 0.12f)
                                                                    } else {
                                                                        MaterialTheme.colorScheme.surfaceVariant
                                                                    },
                                                                )
                                                                .clickable {
                                                                    val options = listOf(1f, 1.25f, 1.5f, 2f)
                                                                    val next = options[(options.indexOf(playbackSpeed) + 1) % options.size]
                                                                    playbackSpeed = next
                                                                    voicePlayer.setPlaybackSpeed(next)
                                                                }
                                                                .padding(horizontal = 6.dp, vertical = 2.dp),
                                                        ) {
                                                            Text("${playbackSpeed}x", color = bodyColor, fontSize = 11.sp)
                                                        }
                                                    }
                                                } else {
                                                    Text(
                                                        "Voice note unavailable",
                                                        color = metaColor,
                                                        fontSize = 14.sp,
                                                        fontStyle = androidx.compose.ui.text.font.FontStyle.Italic,
                                                    )
                                                }
                                            }

                                            item.kind == 2 -> {
                                                if (item.blobId != null) {
                                                    Row(
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                    ) {
                                                        Icon(
                                                            if (isImage) Icons.Filled.Image else Icons.Filled.Description,
                                                            contentDescription = null,
                                                            tint = bodyColor.copy(alpha = 0.82f),
                                                            modifier = Modifier.size(20.dp),
                                                        )
                                                        Column(modifier = Modifier.widthIn(max = 220.dp)) {
                                                            Text(
                                                                item.attachmentName ?: "Attachment",
                                                                color = bodyColor,
                                                                fontSize = 14.sp,
                                                                fontWeight = FontWeight.Medium,
                                                                maxLines = 2,
                                                                overflow = TextOverflow.Ellipsis,
                                                            )
                                                            item.attachmentMime?.takeIf { it.isNotBlank() }?.let { mime ->
                                                                Text(
                                                                    mime,
                                                                    color = metaColor,
                                                                    fontSize = 11.sp,
                                                                    maxLines = 1,
                                                                    overflow = TextOverflow.Ellipsis,
                                                                )
                                                            }
                                                        }
                                                    }
                                                } else {
                                                    Text(
                                                        "Attachment unavailable",
                                                        color = metaColor,
                                                        fontSize = 14.sp,
                                                        fontStyle = androidx.compose.ui.text.font.FontStyle.Italic,
                                                    )
                                                }
                                            }

                                            else -> {
                                                val body = item.text?.takeIf { it.isNotBlank() } ?: item.attachmentName?.takeIf { it.isNotBlank() }
                                                Text(
                                                    body ?: "Message unavailable",
                                                    color = if (body == null) metaColor else bodyColor,
                                                    fontSize = 15.sp,
                                                    lineHeight = 20.sp,
                                                    fontStyle = if (body == null) androidx.compose.ui.text.font.FontStyle.Italic else null,
                                                )
                                            }
                                        }
                                        if (metaLine.isNotEmpty()) {
                                            Spacer(Modifier.height(2.dp))
                                            Text(
                                                metaLine,
                                                color = metaColor,
                                                fontSize = 10.sp,
                                                modifier = Modifier.align(Alignment.End),
                                            )
                                        }
                                        val savedVaultScope = item.savedVaultScope
                                        if (hasAttachment && savedVaultScope != null) {
                                            Spacer(Modifier.height(2.dp))
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                                            ) {
                                                Icon(
                                                    Icons.Filled.Save,
                                                    contentDescription = null,
                                                    tint = GraphiteColors.Verified,
                                                    modifier = Modifier.size(12.dp),
                                                )
                                                Text(
                                                    if (savedVaultScope == VaultUiState.SCOPE_FAMILY) {
                                                        "Saved to Family Vault"
                                                    } else {
                                                        "Saved to Personal Vault"
                                                    },
                                                    color = GraphiteColors.Verified,
                                                    fontSize = 10.sp,
                                                    fontWeight = FontWeight.Medium,
                                                )
                                            }
                                        }
                                        if (pendingDelete != null) {
                                            Spacer(Modifier.height(4.dp))
                                            Row(
                                                modifier = Modifier
                                                    .clip(GraphiteRadii.chip)
                                                    .background(
                                                        if (outgoing) {
                                                            GraphiteColors.OnOutgoingBubble.copy(alpha = 0.10f)
                                                        } else {
                                                            MaterialTheme.colorScheme.surfaceVariant
                                                        },
                                                    )
                                                    .padding(horizontal = 6.dp, vertical = 3.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                Icon(
                                                    Icons.Filled.DeleteOutline,
                                                    contentDescription = null,
                                                    tint = GraphiteColors.Warning,
                                                    modifier = Modifier.size(12.dp),
                                                )
                                                Text(
                                                    if (pendingDelete.forEveryone) {
                                                        "Deleting for everyone in ${pendingDelete.remainingSec}s"
                                                    } else {
                                                        "Deleting in ${pendingDelete.remainingSec}s"
                                                    },
                                                    color = GraphiteColors.Warning,
                                                    fontSize = 10.sp,
                                                )
                                                Text(
                                                    "Undo",
                                                    color = if (outgoing) {
                                                        GraphiteColors.OnOutgoingBubble
                                                    } else {
                                                        MaterialTheme.colorScheme.primary
                                                    },
                                                    fontSize = 11.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    modifier = Modifier
                                                        .clip(GraphiteRadii.chip)
                                                        .background(
                                                            if (outgoing) {
                                                                GraphiteColors.OutgoingBubble
                                                            } else {
                                                                MaterialTheme.colorScheme.surface
                                                            },
                                                        )
                                                        .clickable { vm.onAction(ConversationUiAction.UndoDelete(item.msgIdHex)) }
                                                        .padding(horizontal = 8.dp, vertical = 2.dp),
                                                )
                                            }
                                        }
                                    }
                                }
                                DropdownMenu(
                                    expanded = pendingDelete == null && actionTarget?.msgIdHex == item.msgIdHex,
                                    onDismissRequest = { actionTarget = null },
                                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                ) {
                                    if (hasAttachment) {
                                        DropdownMenuItem(
                                            text = { Text("Save to Vault") },
                                            leadingIcon = { Icon(Icons.Filled.Save, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                actionTarget = null
                                                vaultCopies = emptyList()
                                                copiesLoading = true
                                                saveScope = if (resolvedKind == 1) VaultUiState.SCOPE_FAMILY else VaultUiState.SCOPE_PERSONAL
                                                saveTarget = item
                                            },
                                        )
                                    }
                                    if (hasAttachment && isImage) {
                                        DropdownMenuItem(
                                            text = { Text("Open photo") },
                                            leadingIcon = { Icon(Icons.Filled.Visibility, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                actionTarget = null
                                                item.blobId?.let(onOpenImage)
                                            },
                                        )
                                    }
                                    DropdownMenuItem(
                                        text = { Text("Delete for me") },
                                        leadingIcon = { Icon(Icons.Filled.DeleteOutline, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                        onClick = {
                                            actionTarget = null
                                            vm.onAction(ConversationUiAction.DeleteForMe(item.msgIdHex))
                                        },
                                    )
                                    if (item.isOutgoing && !item.deleted) {
                                        DropdownMenuItem(
                                            text = { Text("Delete for everyone") },
                                            leadingIcon = { Icon(Icons.Filled.Delete, contentDescription = null, tint = GraphiteColors.Danger, modifier = Modifier.size(18.dp)) },
                                            onClick = {
                                                actionTarget = null
                                                vm.onAction(ConversationUiAction.DeleteForEveryone(item.msgIdHex))
                                            },
                                        )
                                    }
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
private fun VaultScopeOption(title: String, subtitle: String, selected: Boolean, onSelect: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(GraphiteRadii.field)
            .clickable(onClick = onSelect)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(
            selected = selected,
            onClick = onSelect,
            colors = RadioButtonDefaults.colors(selectedColor = MaterialTheme.colorScheme.primary),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        }
    }
}

private fun formatMessageTimestamp(ms: Long): String {
    if (ms <= 0L) return ""
    val now = java.util.Calendar.getInstance()
    val then = java.util.Calendar.getInstance().apply { timeInMillis = ms }
    val sameDay = now.get(java.util.Calendar.YEAR) == then.get(java.util.Calendar.YEAR) &&
        now.get(java.util.Calendar.DAY_OF_YEAR) == then.get(java.util.Calendar.DAY_OF_YEAR)
    val pattern = if (sameDay) "HH:mm" else "MMM d, HH:mm"
    return java.text.SimpleDateFormat(pattern, java.util.Locale.getDefault()).format(java.util.Date(ms))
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
    Column(modifier = modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)) {
        HorizontalDivider(thickness = 1.dp, color = MaterialTheme.colorScheme.outlineVariant)
        NavigationBar(
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            tonalElevation = 0.dp,
        ) {
            items.forEach { (route, label, icons) ->
                val active = current == route
                NavigationBarItem(
                    selected = active,
                    onClick = { onSelect(route) },
                    icon = {
                        Icon(
                            if (active) icons.first else icons.second,
                            contentDescription = null,
                            modifier = Modifier.size(22.dp),
                        )
                    },
                    label = { Text(label, maxLines = 1, fontSize = 11.sp) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MaterialTheme.colorScheme.primary,
                        selectedTextColor = MaterialTheme.colorScheme.onSurface,
                        indicatorColor = GraphiteColors.OutgoingBubble,
                        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    ),
                )
            }
        }
    }
}
