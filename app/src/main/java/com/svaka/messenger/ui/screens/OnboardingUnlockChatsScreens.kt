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
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldDefaults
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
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
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.HairlineRow
import com.svaka.messenger.ui.components.MonospaceText
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.components.StatusChip
import com.svaka.messenger.ui.components.StatusLevel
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
private fun graphiteTextColors() = TextFieldDefaults.colors()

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
                .padding(16.dp),
        ) {
            Text("SVAKA", color = MaterialTheme.colorScheme.onSurface, fontSize = 28.sp)
            Text("Private family messenger. No account. No server of ours.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 14.sp)
            Spacer(Modifier.height(20.dp))

            if (state.genesisFingerprint != null) {
                StatusChip("GENESIS CREATED", StatusLevel.VERIFIED)
                Spacer(Modifier.height(12.dp))
                Text("Family Genesis Fingerprint — write this down or compare out of band:", color = MaterialTheme.colorScheme.onSurface)
                Spacer(Modifier.height(8.dp))
                FlatPanel(borderColor = GraphiteColors.Verified) {
                    MonospaceText(state.genesisFingerprint!!, color = MaterialTheme.colorScheme.onSurface)
                }
                Spacer(Modifier.height(16.dp))
                SquareButton("Continue to unlock", onClick = { onNavigate(NavRoutes.UNLOCK) }, style = SquareButtonStyle.Accent)
                return@Column
            }

            if (!choiceMade) {
                FlatPanel {
                    Text("First run — choose how to start", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp)
                    Spacer(Modifier.height(12.dp))
                    SquareButton("Create family", onClick = { choiceMade = true }, style = SquareButtonStyle.Accent, modifier = Modifier.fillMaxWidth())
                    Spacer(Modifier.height(8.dp))
                    SquareButton("Scan invite", onClick = onOpenScan, style = SquareButtonStyle.Plain, modifier = Modifier.fillMaxWidth())
                    Spacer(Modifier.height(8.dp))
                    SquareButton("Restore backup", onClick = { onNavigate(NavRoutes.BACKUP) }, style = SquareButtonStyle.Plain, modifier = Modifier.fillMaxWidth())
                    Spacer(Modifier.height(8.dp))
                    SquareButton("Admin recovery", onClick = { onNavigate("admin_recovery") }, style = SquareButtonStyle.Plain, modifier = Modifier.fillMaxWidth())
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    "SVAKA never uploads your address book, phone number, or keys to a company server.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                )
                return@Column
            }

            FlatPanel(borderColor = MaterialTheme.colorScheme.outline) {
                Text("Create family offline", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp)
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = state.familyLabel,
                    onValueChange = vm::updateLabel,
                    label = { Text("Family label") },
                    singleLine = true,
                    colors = graphiteTextColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = state.adminDisplayName,
                    onValueChange = vm::updateDisplayName,
                    label = { Text("Your display name") },
                    singleLine = true,
                    colors = graphiteTextColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it.take(256) },
                    label = { Text("Recovery passphrase (min 12 chars)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    colors = graphiteTextColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SquareButton(
                        text = if (state.busy) "Creating…" else "Confirm with biometrics & create",
                        onClick = {
                            val bytes = passphrase.toByteArray(Charsets.UTF_8)
                            onRequestBiometric("Confirm family creation") { ok -> vm.createAfterBiometric(ok, bytes) }
                        },
                        enabled = !state.busy,
                        style = SquareButtonStyle.Accent,
                        modifier = Modifier.weight(1f),
                    )
                    SquareButton(
                        text = "Back",
                        onClick = { choiceMade = false },
                        enabled = !state.busy,
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "Device root key is generated inside Android StrongBox/TEE; never exported. Airplane mode works.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp,
                )
            }
            state.error?.let {
                Spacer(Modifier.height(10.dp))
                Text(it, color = GraphiteColors.Danger)
            }
        }
    }
}

@Composable
fun GenesisSetupScreen(genesisFingerprint: String, onDone: () -> Unit) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Genesis setup") },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            FlatPanel(borderColor = GraphiteColors.Verified) {
                Text("Founding admin key generated", color = MaterialTheme.colorScheme.onSurface)
                Spacer(Modifier.height(8.dp))
                MonospaceText(genesisFingerprint, color = MaterialTheme.colorScheme.onSurface)
                Spacer(Modifier.height(8.dp))
                Text(
                    "Compare this Genesis Fingerprint in person or via a trusted channel before relying on the family.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                )
            }
            Spacer(Modifier.height(16.dp))
            Text("Next steps", color = MaterialTheme.colorScheme.onSurface)
            Text(
                "1. Export your Family Recovery Kit offline to USB / printed recovery code.\n2. Invite family members by scanning QR in person and comparing the 6 numbered words.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(20.dp))
            SquareButton("Go to chats", onClick = onDone, style = SquareButtonStyle.Accent)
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
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("SVAKA locked", color = MaterialTheme.colorScheme.onSurface, fontSize = 24.sp, modifier = Modifier.padding(top = 40.dp, bottom = 8.dp))
            StatusChip("STATE: ${lockState.name}", if (lockState == AppLockState.STRICT_LOCKED) StatusLevel.WARNING else StatusLevel.NEUTRAL)
            Spacer(Modifier.height(8.dp))
            Text("Open database and verify integrity on Strict unlock.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
            Spacer(Modifier.height(24.dp))
            SquareButton(
                text = "Unlock with biometrics",
                onClick = { onRequestBiometric("Unlock SVAKA") { ok -> if (ok) vm.unlockWithBiometric() } },
                style = SquareButtonStyle.Accent,
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            SquareButton("Use recovery passphrase", onClick = vm::togglePassphrase, style = SquareButtonStyle.Plain, modifier = Modifier.fillMaxWidth())
            if (state.showPassphraseField) {
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = state.passphraseInput,
                    onValueChange = vm::updatePassphrase,
                    label = { Text("Recovery passphrase") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    colors = graphiteTextColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                SquareButton("Unlock with passphrase", onClick = vm::submitPassphrase, enabled = !state.busy, modifier = Modifier.fillMaxWidth())
            }
            state.error?.let {
                Spacer(Modifier.height(12.dp))
                Text(it, color = GraphiteColors.Danger)
            }
            Spacer(Modifier.height(32.dp))
            HorizontalDivider(color = GraphiteColors.BorderSubtle)
            Spacer(Modifier.height(12.dp))
            SquareButton("Panic Lock (wipe RAM keys now)", onClick = vm::panicLock, style = SquareButtonStyle.Destructive, modifier = Modifier.fillMaxWidth())
        }
    }
}

@Composable
fun ChatsScreen(
    vm: com.svaka.messenger.ui.viewmodel.ChatsViewModel,
    syncLabel: String,
    onOpenConversation: (String) -> Unit,
    onNavigateTab: (String) -> Unit,
    onInvite: () -> Unit,
    onScan: () -> Unit,
    onPanicLock: () -> Unit,
    onSettings: () -> Unit,
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val layoutDirection = LocalLayoutDirection.current
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            GraphiteTopBar(title = "Chats") {
                StatusChip(label = syncLabel.take(12), level = StatusLevel.NEUTRAL)
            }
        },
        bottomBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .windowInsetsPadding(
                        WindowInsets.navigationBars.union(WindowInsets.displayCutout)
                            .only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal),
                    ),
            ) {
                MainBottomTabs(current = "chats", onSelect = onNavigateTab)
                Row(
                    modifier = Modifier.fillMaxWidth().padding(6.dp),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                ) {
                    SquareButton("Scan QR", onClick = onScan)
                    SquareButton("Settings", onClick = onSettings)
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
            Row(modifier = Modifier.fillMaxWidth().padding(8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SquareButton("Sync now", onClick = vm::syncNow, enabled = !state.isSyncInProgress, modifier = Modifier.weight(1f))
                SquareButton("Invite", onClick = onInvite, style = SquareButtonStyle.Accent, modifier = Modifier.weight(1f))
                SquareButton("Panic Lock", onClick = onPanicLock, style = SquareButtonStyle.Destructive)
            }
            OutlinedTextField(
                value = state.searchQuery,
                onValueChange = vm::onSearch,
                placeholder = { Text("Search messages on this device", color = MaterialTheme.colorScheme.onSurfaceVariant) },
                singleLine = true,
                colors = graphiteTextColors(),
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
            )
            Text(
                state.syncStatusLabel,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
            )
            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(bottom = innerPadding.calculateBottomPadding()),
            ) {
                val list = if (state.searchQuery.isBlank()) state.rows else state.searchResults
                if (list.isEmpty()) {
                    item {
                        Box(modifier = Modifier.fillMaxWidth().padding(32.dp), contentAlignment = Alignment.Center) {
                            Text("No conversations yet — invite family to get started.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                items(list, key = { it.conversationIdHex }) { row ->
                    HairlineRow(onClick = { onOpenConversation(row.conversationIdHex) }) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(row.title, color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp)
                            Text(row.subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 14.sp, maxLines = 1)
                        }
                        if (row.unreadCount > 0) StatusChip("${row.unreadCount}", StatusLevel.VERIFIED)
                    }
                }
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
                SquareButton("Call", onClick = onCall)
                SquareButton("Backfill", onClick = onBackfill)
                SquareButton("Info", onClick = onGroupInfo)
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
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    SquareButton("Attach file", onClick = { attachLauncher.launch(arrayOf("*/*")) }, modifier = Modifier.weight(1f))
                    SquareButton(
                        text = if (recording) "Stop voice ${recordingSeconds}s" else "Voice note",
                        onClick = {
                            if (recording) {
                                toggleVoiceRecording()
                            } else {
                                startRecordingWithPermissionCheck()
                            }
                        },
                        style = if (recording) SquareButtonStyle.Destructive else SquareButtonStyle.Plain,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(modifier = Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = state.composerText,
                        onValueChange = { vm.onAction(ConversationUiAction.UpdateComposer(it)) },
                        placeholder = { Text("Encrypted message", color = MaterialTheme.colorScheme.onSurfaceVariant) },
                        modifier = Modifier.weight(1f),
                        colors = graphiteTextColors(),
                        maxLines = 4,
                    )
                    Spacer(Modifier.padding(horizontal = 4.dp))
                    SquareButton("Send", onClick = { vm.onAction(ConversationUiAction.SendText) }, style = SquareButtonStyle.Accent)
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
                reverseLayout = false,
            ) {
                items(paging.itemCount) { index ->
                    val item = paging[index]
                    if (item != null) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            horizontalAlignment = if (item.isOutgoing) Alignment.End else Alignment.Start,
                        ) {
                            FlatPanel(
                                borderColor = if (item.isOutgoing) MaterialTheme.colorScheme.primary else GraphiteColors.Border,
                                backgroundColor = if (item.isOutgoing) MaterialTheme.colorScheme.surface else MaterialTheme.colorScheme.background,
                            ) {
                                Text(item.senderName, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    if (item.deleted) {
                                        "Message deleted (best-effort on synced devices)"
                                    } else {
                                        item.text ?: item.attachmentName ?: "[${item.kind} attachment]"
                                    },
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontSize = 16.sp,
                                )
                                if (!item.deleted && item.kind == 4 && item.blobId != null) {
                                    Spacer(Modifier.height(4.dp))
                                    val secs = (item.voiceDurationMs ?: 0L) / 1000
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        SquareButton(
                                            if (playingBlobId == item.blobId && voicePlayer.isPlaying) {
                                                "Pause voice note (${secs}s)"
                                            } else {
                                                "Play voice note (${secs}s)"
                                            },
                                            onClick = { toggleVoicePlayback(item.blobId, item.attachmentMime) },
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
                                        "View image",
                                        onClick = { onOpenImage(item.blobId) },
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
    Row(modifier = modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)) {
        listOf("chats" to "Chats", "vault" to "Vault", "family" to "Family", "security_center" to "Security").forEach { (route, label) ->
            val active = current == route
            Column(
                modifier = Modifier
                    .weight(1f)
                    .background(if (active) MaterialTheme.colorScheme.surfaceVariant else MaterialTheme.colorScheme.surface)
                    .clickable { onSelect(route) }
                    .padding(vertical = 12.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    label,
                    color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                )
            }
        }
    }
}
