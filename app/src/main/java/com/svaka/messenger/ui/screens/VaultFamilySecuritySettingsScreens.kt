package com.svaka.messenger.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.SecurityEventType
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.ui.components.FlatPanel
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.HairlineRow
import com.svaka.messenger.ui.components.MonospaceText
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.components.StatusChip
import com.svaka.messenger.ui.components.StatusLevel
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.viewmodel.FamilyViewModel
import com.svaka.messenger.ui.viewmodel.SecurityCenterViewModel
import com.svaka.messenger.ui.viewmodel.SettingsViewModel
import com.svaka.messenger.ui.viewmodel.VaultUiState
import com.svaka.messenger.ui.viewmodel.VaultViewModel
import kotlinx.coroutines.launch

@Composable
private fun settingsFieldColors() = TextFieldDefaults.colors()

@Composable
fun GroupInfoScreen(conversationIdHex: String, safetyNumberDisplay: String, onBack: () -> Unit, onScanSafetyQr: () -> Unit) {
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Group info & safety number", onBack = onBack)
        Column(modifier = Modifier.padding(16.dp)) {
            Text("Conversation ID", color = GraphiteColors.TextSecondary, fontSize = 12.sp)
            MonospaceText(conversationIdHex)
            Spacer(Modifier.height(16.dp))
            FlatPanel(borderColor = GraphiteColors.InteractiveBorder) {
                Text("Member Safety Number (SHA-256 over sorted active device keys + memberId)", color = GraphiteColors.TextPrimary, fontSize = 13.sp)
                Spacer(Modifier.height(8.dp))
                MonospaceText(safetyNumberDisplay, color = GraphiteColors.TextPrimary)
            }
            Spacer(Modifier.height(16.dp))
            SquareButton("Verify peer safety QR (flag secure)", onClick = onScanSafetyQr, style = SquareButtonStyle.Accent, modifier = Modifier.fillMaxWidth())
        }
    }
}

@Composable
fun VaultScreen(
    vm: VaultViewModel,
    onOpenFolder: (Int, String) -> Unit,
    onOpenItem: (String) -> Unit,
    onOpenViewer: (String) -> Unit,
    onNavigateTab: (String) -> Unit,
    onUnlockVault: () -> Unit,
    loadThumbnail: (String) -> ByteArray? = { null },
) {
    val state by vm.uiState.collectAsState()
    val safLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.importFromSaf(uri.toString())
    }

    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Vault")
        Row(modifier = Modifier.fillMaxWidth().padding(8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SquareButton(
                "Shared (Family)",
                onClick = { vm.switchScope(VaultUiState.SCOPE_FAMILY) },
                style = if (state.scopeType == VaultUiState.SCOPE_FAMILY) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                modifier = Modifier.weight(1f),
            )
            SquareButton(
                "Personal",
                onClick = { vm.switchScope(VaultUiState.SCOPE_PERSONAL) },
                style = if (state.scopeType == VaultUiState.SCOPE_PERSONAL) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                modifier = Modifier.weight(1f),
            )
        }
        if (state.vaultLocked) {
            FlatPanel(borderColor = GraphiteColors.Warning, modifier = Modifier.padding(12.dp).fillMaxWidth()) {
                Text("Vault is locked — file keys are not in RAM.", color = GraphiteColors.Warning)
                Spacer(Modifier.height(8.dp))
                SquareButton("Unlock vault (biometrics)", onClick = onUnlockVault, style = SquareButtonStyle.Accent)
            }
        } else {
            Text(
                "Folder: ${state.folderPath.ifEmpty { "/" }} (tap to open)",
                color = GraphiteColors.TextSecondary, fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 12.dp).clickable { onOpenFolder(state.scopeType, state.folderPath) },
            )
            LazyColumn(modifier = Modifier.weight(1f)) {
                items(state.items, key = { it.fileVersionId.joinToString("") { b -> "%02x".format(b) } }) { item ->
                    val idHex = item.fileVersionId.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }
                    HairlineRow(onClick = { onOpenItem(idHex) }) {
                        val thumbBytes = remember(item.blobId, state.vaultLocked) {
                            if (state.vaultLocked) null else runCatching { loadThumbnail(item.blobId) }.getOrNull()
                        }
                        val thumbBitmap = remember(thumbBytes) {
                            thumbBytes?.let { runCatching { android.graphics.BitmapFactory.decodeByteArray(it, 0, it.size) }.getOrNull() }
                        }
                        if (thumbBitmap != null) {
                            Image(
                                bitmap = thumbBitmap.asImageBitmap(),
                                contentDescription = "Encrypted thumbnail",
                                contentScale = ContentScale.Crop,
                                modifier = Modifier.padding(end = 8.dp).width(44.dp).height(44.dp),
                            )
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(item.filename, color = GraphiteColors.TextPrimary, fontSize = 15.sp)
                            Text("${item.mimeType} · ${item.plainSizeBytes} B", color = GraphiteColors.TextSecondary, fontSize = 12.sp)
                        }
                        SquareButton("Versions", onClick = { onOpenItem(idHex) })
                        SquareButton("View", onClick = { onOpenViewer(item.blobId) })
                    }
                }
                if (state.items.isEmpty()) {
                    item {
                        Text("No items in this folder yet. Import a file to encrypt it into `.svblob` storage.", color = GraphiteColors.TextSecondary, modifier = Modifier.padding(16.dp))
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth().padding(8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SquareButton("Import via SAF", onClick = { safLauncher.launch(arrayOf("*/*")) }, style = SquareButtonStyle.Accent, modifier = Modifier.weight(1f))
            }
        }
        state.statusMessage?.let { Text(it, color = GraphiteColors.TextSecondary, fontSize = 12.sp, modifier = Modifier.padding(8.dp)) }
        MainBottomTabs(current = "vault", onSelect = onNavigateTab)
    }
}

@Composable
fun VaultFolderScreen(scope: Int, folderId: String, onBack: () -> Unit) {
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Folder $folderId", onBack = onBack)
        Text("Scope ${if (scope == 1) "Shared Family" else "Personal"}. Folder contents sync only inside allowed MLS scope.", color = GraphiteColors.TextSecondary, modifier = Modifier.padding(16.dp))
    }
}

@Composable
fun VaultItemScreen(
    versionIdHex: String,
    onBack: () -> Unit,
    onOpenViewer: (String) -> Unit,
    onExportFile: suspend (android.net.Uri) -> Result<Long> = { Result.failure(IllegalStateException("Export unavailable")) },
) {
    var exportStatus by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("*/*"),
    ) { uri ->
        if (uri != null) {
            exportStatus = "Exporting…"
            scope.launch {
                val r = onExportFile(uri)
                exportStatus = r.fold(
                    onSuccess = { "Exported $it bytes — plaintext now lives only at your chosen destination" },
                    onFailure = { "Export failed: ${it.message?.take(100)}" },
                )
            }
        }
    }
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg).padding(16.dp).verticalScroll(rememberScrollState())) {
        GraphiteTopBar("File version details", onBack = onBack)
        Spacer(Modifier.height(12.dp))
        Text("Version ID", color = GraphiteColors.TextSecondary, fontSize = 12.sp)
        MonospaceText(versionIdHex)
        Spacer(Modifier.height(16.dp))
        Text("Versions & conflicts are tracked via immutable parent version hashes. Restoring an older version writes a new head version — never rewrites history.", color = GraphiteColors.TextSecondary)
        Spacer(Modifier.height(16.dp))
        SquareButton("Open in secure viewer (flag secure)", onClick = { onOpenViewer(versionIdHex) }, style = SquareButtonStyle.Accent, modifier = Modifier.fillMaxWidth())
        Spacer(Modifier.height(12.dp))
        SquareButton("Export copy via SAF…", onClick = { exportLauncher.launch("vault-export") }, modifier = Modifier.fillMaxWidth())
        exportStatus?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, color = GraphiteColors.TextPrimary, fontSize = 12.sp)
        }
        Spacer(Modifier.height(8.dp))
        Text("SAF export decrypts to a user-picked location and warns: exported plaintext leaves vault protection and chat timers do not apply.", color = GraphiteColors.Warning, fontSize = 12.sp)
    }
}

@Composable
fun ViewerScreen(
    blobId: String,
    lockState: AppLockState,
    onClose: () -> Unit,
    openPlaintextForBlob: (String) -> java.io.InputStream? = { null },
    thumbnailCache: com.svaka.messenger.vault.media.EncryptedThumbnailCache? = null,
) {
    var bitmap by remember(blobId) { mutableStateOf<android.graphics.Bitmap?>(null) }
    var loadFailed by remember(blobId) { mutableStateOf(false) }
    // Close viewer + FDs immediately when vault/app lock triggers (Algorithm F, route guard);
    // the decoded bitmap lives only in RAM and is recycled on lock/dispose.
    LaunchedEffect(lockState) {
        if (lockState != AppLockState.FULLY_UNLOCKED) {
            bitmap?.recycle()
            bitmap = null
            onClose()
        }
    }
    LaunchedEffect(blobId, lockState) {
        if (lockState != AppLockState.FULLY_UNLOCKED) return@LaunchedEffect
        loadFailed = false
        val decoded = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                val stream = openPlaintextForBlob(blobId) ?: return@runCatching null
                stream.use { input ->
                    val out = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(64 * 1024)
                    var total = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        require(total <= MAX_IMAGE_BYTES) { "image exceeds viewer memory cap" }
                        out.write(buf, 0, n)
                    }
                    val bytes = out.toByteArray()
                    // Bounds-downsample: never decode more than ~4096px per side into RAM.
                    val bounds = android.graphics.BitmapFactory.Options().apply {
                        inJustDecodeBounds = true
                        android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, this)
                    }
                    var sample = 1
                    while (
                        (bounds.outWidth > 0 && bounds.outWidth / sample > 4096) ||
                        (bounds.outHeight > 0 && bounds.outHeight / sample > 4096)
                    ) {
                        sample *= 2
                    }
                    val opts = android.graphics.BitmapFactory.Options().apply { inSampleSize = sample }
                    android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
                }
            }.getOrNull()
        }
        bitmap = decoded
        loadFailed = decoded == null
        // Cache a small encrypted thumbnail (RAM-keyed, cleared on lock) for list previews.
        if (decoded != null && thumbnailCache != null) {
            runCatching {
                val thumb = android.graphics.Bitmap.createScaledBitmap(
                    decoded,
                    minOf(decoded.width, 128),
                    if (decoded.width > 0) {
                        (decoded.height * minOf(decoded.width, 128) / decoded.width).coerceAtLeast(1)
                    } else {
                        128
                    },
                    true,
                )
                val jpg = java.io.ByteArrayOutputStream()
                thumb.compress(android.graphics.Bitmap.CompressFormat.JPEG, 70, jpg)
                val ok = thumbnailCache.put("vault", blobId, jpg.toByteArray())
                if (thumb != decoded) thumb.recycle()
                if (!ok) jpg.reset()
            }
        }
    }
    DisposableEffect(blobId) {
        onDispose {
            bitmap?.recycle()
            bitmap = null
        }
    }
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Secure viewer — zero plaintext on disk", onBack = onClose)
        Text("Blob: $blobId", color = GraphiteColors.TextSecondary, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 16.dp))
        val current = bitmap
        if (current != null) {
            Image(
                bitmap = current.asImageBitmap(),
                contentDescription = "Vault image",
                contentScale = ContentScale.Fit,
                modifier = Modifier.padding(16.dp).fillMaxWidth().weight(1f, fill = false),
            )
        } else {
            FlatPanel(modifier = Modifier.padding(16.dp).fillMaxWidth()) {
                Text(
                    if (loadFailed) {
                        "Could not render this blob as an image (PDFs use the memfd PdfRenderer; media plays via the decrypting DataSource)."
                    } else {
                        "Decrypting…"
                    },
                    color = GraphiteColors.TextPrimary, fontSize = 13.sp,
                )
            }
        }
        Text("Closes automatically on lock; no plaintext touches disk.", color = GraphiteColors.TextSecondary, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 16.dp))
    }
}

private const val MAX_IMAGE_BYTES = 32 * 1024 * 1024

/**
 * Encrypted `.svbackup` create/restore via SAF (no broad storage permission). The passphrase
 * is held only in transient composable state and zeroized after each operation; restore is
 * staging-authenticated before any live rows change (see BackupService).
 */
@Composable
fun BackupScreen(
    onBack: () -> Unit,
    onCreateBackup: suspend (android.net.Uri, ByteArray) -> Result<Long>,
    onRestoreBackup: suspend (android.net.Uri, ByteArray) -> Result<Long>,
    onExportRecoveryKit: suspend (android.net.Uri, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Recovery Kit export unavailable"))
    },
) {
    var passphrase by remember { mutableStateOf("") }
    var status by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    fun runAction(uri: android.net.Uri, action: suspend (android.net.Uri, ByteArray) -> Result<Long>, label: String) {
        val pass = passphrase.toByteArray(Charsets.UTF_8)
        if (pass.size < 12) {
            status = "Backup passphrase must be at least 12 characters"
            pass.fill(0)
            return
        }
        busy = true
        scope.launch {
            val r = try {
                action(uri, pass)
            } finally {
                pass.fill(0)
            }
            busy = false
            passphrase = ""
            status = r.fold(
                onSuccess = { "$label complete ($it unit(s))" },
                onFailure = { "$label failed: ${it.message?.take(100)}" },
            )
        }
    }

    val createLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        uri?.let { runAction(it, onCreateBackup, "Backup") }
    }
    val restoreLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { runAction(it, onRestoreBackup, "Restore") }
    }
    var kitPassphrase by remember { mutableStateOf("") }
    val kitLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) {
            val pass = kitPassphrase.toByteArray(Charsets.UTF_8)
            if (pass.size < 12) {
                status = "Recovery Kit passphrase must be at least 12 characters"
                pass.fill(0)
            } else {
                busy = true
                scope.launch {
                    val r = try {
                        onExportRecoveryKit(uri, pass)
                    } finally {
                        pass.fill(0)
                    }
                    busy = false
                    kitPassphrase = ""
                    status = r.fold(
                        onSuccess = { "Recovery Kit exported ($it bytes) — store it offline and never share the passphrase" },
                        onFailure = { "Recovery Kit export failed: ${it.message?.take(100)}" },
                    )
                }
            }
        }
    }

    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Backup & restore (.svbackup)", onBack = onBack)
        Column(modifier = Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
            Text(
                "Encrypted with Argon2id + AES-GCM-Tink. Store the file offline; losing the passphrase means losing the backup. Restore never overwrites live roster revocations.",
                color = GraphiteColors.TextSecondary, fontSize = 13.sp,
            )
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it.take(256) },
                label = { Text("Backup passphrase (min 12 chars)") },
                visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(16.dp))
            SquareButton(
                if (busy) "Working…" else "Create encrypted backup",
                onClick = { createLauncher.launch("svaka-backup.svbackup") },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            SquareButton(
                "Restore from backup file",
                onClick = { restoreLauncher.launch(arrayOf("*/*")) },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            )
            status?.let {
                Spacer(Modifier.height(16.dp))
                Text(it, color = GraphiteColors.TextPrimary, fontSize = 13.sp)
            }
            Spacer(Modifier.height(24.dp))
            Text("Family Recovery Kit", color = GraphiteColors.Accent, fontSize = 14.sp)
            Spacer(Modifier.height(8.dp))
            Text(
                "Sealed admin-succession kit for recovering the family if every admin device is lost. Export once at setup, enter a strong passphrase, and store the file offline.",
                color = GraphiteColors.TextSecondary, fontSize = 13.sp,
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = kitPassphrase,
                onValueChange = { kitPassphrase = it.take(256) },
                label = { Text("Recovery Kit passphrase (min 12 chars)") },
                visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            SquareButton(
                "Export Family Recovery Kit",
                onClick = { kitLauncher.launch("svaka-recovery-kit.svkrec") },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
fun FamilyScreen(vm: FamilyViewModel, onOpenDevice: (String) -> Unit, onInvite: () -> Unit, onSecurityCenter: () -> Unit, onNavigateTab: (String) -> Unit) {
    val state by vm.uiState.collectAsState()
    LaunchedEffect(Unit) { vm.refresh() }
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Family")
        Row(modifier = Modifier.fillMaxWidth().padding(8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SquareButton("Invite member", onClick = onInvite, style = SquareButtonStyle.Accent, modifier = Modifier.weight(1f))
            SquareButton("Security Center", onClick = onSecurityCenter, modifier = Modifier.weight(1f))
        }
        LazyColumn(modifier = Modifier.weight(1f)) {
            items(state.entries) { entry ->
                val roleLabel = when (entry.member.role) {
                    MemberRole.FOUNDING_ADMIN.wire -> "Founding admin"
                    MemberRole.CO_ADMIN.wire -> "Co-admin"
                    else -> "Member"
                }
                Text("${entry.member.displayName} · $roleLabel", color = GraphiteColors.Accent, modifier = Modifier.padding(12.dp, 10.dp, 12.dp, 4.dp))
                for (dev in entry.devices) {
                    val hex = dev.deviceId.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }
                    HairlineRow(onClick = { onOpenDevice(hex) }) {
                        Column(modifier = Modifier.weight(1f)) {
                            MonospaceText("device ${hex.take(16)}…")
                            val levelLabel = when (dev.securityLevel) {
                                2 -> "StrongBox"
                                1 -> "TEE"
                                else -> "other"
                            }
                            Text("level $levelLabel · boot state ${dev.bootState}", color = GraphiteColors.TextSecondary, fontSize = 12.sp)
                        }
                        StatusChip(if (dev.status == 1) "ACTIVE" else "REVOKED", if (dev.status == 1) StatusLevel.VERIFIED else StatusLevel.DANGER)
                    }
                }
            }
            if (state.entries.isEmpty()) {
                item { Text("No members loaded (locked or fresh family).", color = GraphiteColors.TextSecondary, modifier = Modifier.padding(16.dp)) }
            }
        }
        MainBottomTabs(current = "family", onSelect = onNavigateTab)
    }
}

@Composable
fun DeviceDetailScreen(
    deviceIdHex: String,
    onRevokeConfirmed: (targetDeviceHex: String) -> Unit,
    onBack: () -> Unit,
) {
    var showDialog by remember { mutableStateOf(false) }
    if (showDialog) {
        AlertDialog(
            onDismissRequest = { showDialog = false },
            title = { Text("Revoke this device?") },
            text = {
                Text(
                    "Revokes ONLY this phone/tablet. The person's other devices keep working. " +
                        "A sequencer removes this leaf from Family, 1:1 and Self-Sync groups, and its push target is deleted. " +
                        "Data already decrypted on that phone cannot be wiped remotely.",
                )
            },
            confirmButton = {
                SquareButton("Revoke this device", onClick = {
                    showDialog = false
                    onRevokeConfirmed(deviceIdHex)
                }, style = SquareButtonStyle.Destructive)
            },
            dismissButton = { SquareButton("Keep device", onClick = { showDialog = false }) },
        )
    }
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Device details", onBack = onBack)
        Column(modifier = Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
            Text("Device ID (= SHA-256 hardware public key)", color = GraphiteColors.TextSecondary, fontSize = 12.sp)
            MonospaceText(deviceIdHex)
            Spacer(Modifier.height(16.dp))
            SquareButton("Revoke single device (biometric confirm)", onClick = { showDialog = true }, style = SquareButtonStyle.Destructive, modifier = Modifier.fillMaxWidth())
        }
    }
}

@Composable
fun SecurityCenterScreen(vm: SecurityCenterViewModel, onBack: (() -> Unit)? = null, onNavigateTab: (String) -> Unit) {
    val state by vm.uiState.collectAsState()
    LaunchedEffect(Unit) { vm.refresh() }
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Security Center", onBack = onBack)
        LazyColumn(modifier = Modifier.weight(1f)) {
            item {
                Text("Security posture (read-only until you tap an action)", color = GraphiteColors.TextPrimary, modifier = Modifier.padding(12.dp))
                for (line in state.postureLines) {
                    Text("• $line", color = GraphiteColors.TextSecondary, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp))
                }
            }
            item {
                Row(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("Unacknowledged alerts: ${state.unacknowledged.size}", color = if (state.unacknowledged.isNotEmpty()) GraphiteColors.Warning else GraphiteColors.Verified, modifier = Modifier.weight(1f))
                    if (state.unacknowledged.isNotEmpty()) SquareButton("Review all", onClick = vm::acknowledgeAllUnacknowledged)
                }
            }
            items(state.unacknowledged, key = { "unack_" + it.eventId.joinToString("") { b -> "%02x".format(b) } }) { ev ->
                HairlineRow {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(eventLabel(ev.eventType), color = GraphiteColors.Warning)
                        MonospaceText(java.text.DateFormat.getDateTimeInstance().format(java.util.Date(ev.occurredAtMs)))
                    }
                    SquareButton("Acknowledge", onClick = { vm.acknowledge(ev.eventId) })
                }
            }
            item {
                Text("Append-only audit log", color = GraphiteColors.TextPrimary, modifier = Modifier.padding(12.dp))
            }
            items(state.recent, key = { "ev_" + it.eventId.joinToString("") { b -> "%02x".format(b) } }) { ev ->
                HairlineRow {
                    Column {
                        Text(eventLabel(ev.eventType), color = GraphiteColors.TextPrimary)
                        MonospaceText(java.text.DateFormat.getDateTimeInstance().format(java.util.Date(ev.occurredAtMs)) + if (ev.acknowledgedAtMs != null) " · reviewed" else " · NEW")
                    }
                }
            }
        }
        MainBottomTabs(current = "security_center", onSelect = onNavigateTab)
    }
}

private fun eventLabel(type: Int): String = SecurityEventType.entries.firstOrNull { it.wire == type }?.name ?: "EVENT_$type"

@Composable
fun SettingsScreen(
    vm: SettingsViewModel,
    onRequestBiometric: (String, (Boolean) -> Unit) -> Unit,
    onBackup: () -> Unit,
    onOfflineSync: () -> Unit,
    onOfflineHelp: () -> Unit,
    onLicenses: () -> Unit,
    onBack: () -> Unit,
    storageInfo: String,
    nativeInfo: String,
) {
    val state by vm.uiState.collectAsState()
    var ntfyInput by remember(state.ntfyDistributorUrl) { mutableStateOf(state.ntfyDistributorUrl) }
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Settings", onBack = onBack)
        Column(modifier = Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
            Text("Appearance", color = GraphiteColors.Accent)
            Row(verticalAlignment = Alignment.CenterVertically) {
                SquareButton("OLED black: ${if (state.oledBlack) "ON" else "OFF"}", onClick = { vm.setOledBlack(!state.oledBlack) })
                Spacer(Modifier.padding(4.dp))
                SquareButton("Amber accent: ${if (state.amberAccent) "ON" else "OFF"}", onClick = { vm.setAmberAccent(!state.amberAccent) })
            }

            Spacer(Modifier.height(16.dp))
            Text("Privacy defaults", color = GraphiteColors.Accent)
            SquareButton("Read receipts: ${if (state.readReceiptsDefault) "ON" else "OFF (default)"}", onClick = { vm.setReadReceiptsDefault(!state.readReceiptsDefault) }, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(6.dp))
            SquareButton("Typing indicators: ${if (state.typingIndicatorsDefault) "ON" else "OFF (default)"}", onClick = { vm.setTypingDefault(!state.typingIndicatorsDefault) }, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(6.dp))
            Text("Typing throttle ≤1 per ${vm.typingThrottleMs / 1000}s · auto-expire ≤${vm.typingAutoExpireMs / 1000}s", color = GraphiteColors.TextSecondary, fontSize = 12.sp)

            Spacer(Modifier.height(16.dp))
            Text("App Lock & mode (biometric required to change)", color = GraphiteColors.Accent)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SquareButton(
                    "Standard",
                    onClick = { onRequestBiometric("Change to Standard mode") { ok -> vm.setLockMode(LockMode.STANDARD, ok) } },
                    style = if (state.lockMode == LockMode.STANDARD) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                )
                SquareButton(
                    "Strict",
                    onClick = { onRequestBiometric("Switch to Strict lock mode") { ok -> vm.setLockMode(LockMode.STRICT, ok) } },
                    style = if (state.lockMode == LockMode.STRICT) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                )
            }
            Text("Strict closes SQLCipher + Rust caches on lock and stages incoming ciphertext un-acknowledged past 50 MB cap.", color = GraphiteColors.TextSecondary, fontSize = 12.sp)

            Spacer(Modifier.height(16.dp))
            Text("Backup, offline sync & storage", color = GraphiteColors.Accent)
            SquareButton("Backup & Restore (.svbackup)", onClick = onBackup, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(6.dp))
            SquareButton("Offline Sync / USB .svsync bundles", onClick = onOfflineSync, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(6.dp))
            Text(storageInfo, color = GraphiteColors.TextSecondary, fontSize = 12.sp)

            Spacer(Modifier.height(16.dp))
            Text("Network (STUN / ntfy push distributor)", color = GraphiteColors.Accent)
            OutlinedTextField(
                value = ntfyInput, onValueChange = { ntfyInput = it },
                label = { Text("ntfy / UnifiedPush distributor https URL") },
                singleLine = true, colors = settingsFieldColors(), modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(6.dp))
            SquareButton("Save network URL (biometric)", onClick = {
                onRequestBiometric("Change network settings") { ok -> vm.setNtfyUrl(ntfyInput, ok) }
            }, modifier = Modifier.fillMaxWidth())

            Spacer(Modifier.height(16.dp))
            Text("About, offline help & notices", color = GraphiteColors.Accent)
            Text(nativeInfo, color = GraphiteColors.TextSecondary, fontSize = 12.sp)
            Spacer(Modifier.height(6.dp))
            SquareButton("Offline plain-language help guide", onClick = onOfflineHelp, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(6.dp))
            SquareButton("About & open-source licenses (THIRD_PARTY_NOTICES)", onClick = onLicenses, modifier = Modifier.fillMaxWidth())
            state.message?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = GraphiteColors.Warning, fontSize = 12.sp)
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
fun AssetDocumentScreen(title: String, assetPath: String, onBack: () -> Unit) {
    val context = LocalContext.current
    val content by androidx.compose.runtime.produceState<String>(initialValue = "Loading…", assetPath) {
        value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                context.assets.open(assetPath).use { String(it.readBytes(), Charsets.UTF_8) }
            }.getOrDefault("Document not found in app assets: $assetPath")
        }
    }
    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar(title, onBack = onBack)
        Column(modifier = Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
            Text(content, color = GraphiteColors.TextPrimary, fontSize = 13.sp, fontFamily = FontFamily.SansSerif)
        }
    }
}
