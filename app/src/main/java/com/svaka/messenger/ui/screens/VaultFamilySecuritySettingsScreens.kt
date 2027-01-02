package com.svaka.messenger.ui.screens

import android.graphics.BitmapFactory
import android.net.Uri
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.FileUpload
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.SettingsBackupRestore
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.SecurityEventType
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.security.lock.LockMode
import com.svaka.messenger.ui.components.FlatPanel
import com.svaka.messenger.ui.components.GraphiteIconButton
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.HairlineRow
import com.svaka.messenger.ui.components.MonospaceText
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.components.StatusChip
import com.svaka.messenger.ui.components.StatusLevel
import com.svaka.messenger.ui.findActivity
import com.svaka.messenger.ui.secureFlagsEnabled
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.theme.GraphiteRadii
import com.svaka.messenger.ui.viewmodel.FamilyViewModel
import com.svaka.messenger.ui.viewmodel.SecurityCenterViewModel
import com.svaka.messenger.ui.viewmodel.SettingsViewModel
import com.svaka.messenger.ui.viewmodel.VaultUiState
import com.svaka.messenger.ui.viewmodel.VaultViewModel
import com.svaka.messenger.vault.pdf.PdfViewerSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
private fun settingsFieldColors() = com.svaka.messenger.ui.components.svakaTextFieldColors()

@Composable
fun GroupInfoScreen(
    conversationIdHex: String,
    safetyNumberDisplay: String,
    onBack: () -> Unit,
    onScanSafetyQr: () -> Unit,
) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Chat info & safety number", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            Text("Conversation reference", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            MonospaceText(conversationIdHex)
            Spacer(Modifier.height(16.dp))
            FlatPanel {
                Text(
                    "Safety number",
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 14.sp,
                )
                Text(
                    "Unique to your family's active phones. Compare it in person with the other member.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp,
                )
                Spacer(Modifier.height(8.dp))
                MonospaceText(safetyNumberDisplay, color = MaterialTheme.colorScheme.onSurface)
            }
            Spacer(Modifier.height(16.dp))
            SquareButton(
                "Verify by QR code",
                onClick = onScanSafetyQr,
                style = SquareButtonStyle.Accent,
                icon = Icons.Filled.VerifiedUser,
                modifier = Modifier.fillMaxWidth(),
            )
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
    unlockThen: (String, () -> Unit, () -> Unit) -> Unit = { _, onReady, _ -> onReady() },
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val safLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val uriString = uri.toString()
            unlockThen("Unlock to import files", { vm.importFromSaf(uriString) }, {})
        }
    }
    var deleteTarget by remember { mutableStateOf<Pair<String, String>?>(null) }

    deleteTarget?.let { (idHex, name) ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            title = { Text("Delete file?") },
            text = {
                Text(
                    "$name moves to Trash and is permanently purged after 30 days.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 14.sp,
                )
            },
            confirmButton = {
                SquareButton(
                    "Delete",
                    onClick = {
                        deleteTarget = null
                        vm.moveToTrash(idHex)
                    },
                    style = SquareButtonStyle.Destructive,
                )
            },
            dismissButton = { SquareButton("Cancel", onClick = { deleteTarget = null }) },
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Vault") },
        bottomBar = { MainBottomTabs(current = "vault", onSelect = onNavigateTab) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding),
        ) {
            if (state.vaultLocked) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Box(
                        modifier = Modifier
                            .size(72.dp)
                            .background(MaterialTheme.colorScheme.surface, CircleShape)
                            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, CircleShape),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(32.dp))
                    }
                    Spacer(Modifier.height(16.dp))
                    Text("Vault is locked", color = MaterialTheme.colorScheme.onSurface, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Unlock to see your files.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 14.sp,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(24.dp))
                    SquareButton(
                        "Unlock",
                        onClick = onUnlockVault,
                        style = SquareButtonStyle.Accent,
                        icon = Icons.Filled.LockOpen,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            } else {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp)
                        .clip(GraphiteRadii.field)
                        .background(MaterialTheme.colorScheme.surface)
                        .padding(3.dp),
                    horizontalArrangement = Arrangement.spacedBy(3.dp),
                ) {
                    listOf(VaultUiState.SCOPE_FAMILY to "Family", VaultUiState.SCOPE_PERSONAL to "Personal").forEach { (scope, label) ->
                        val selected = state.scopeType == scope
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(GraphiteRadii.chip)
                                .background(if (selected) MaterialTheme.colorScheme.primary else Color.Transparent)
                                .clickable { vm.switchScope(scope) }
                                .padding(vertical = 9.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                label,
                                color = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                                fontSize = 13.sp,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenFolder(state.scopeType, state.folderPath) }
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Filled.FolderOpen,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        state.folderPath.ifBlank { "All files" },
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.sp,
                    )
                }
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(bottom = 8.dp),
                ) {
                    items(state.items, key = { it.fileVersionId.joinToString("") { b -> "%02x".format(b) } }) { item ->
                        val idHex = item.fileVersionId.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }
                        var thumbBitmap by remember(item.blobId, state.vaultLocked) { mutableStateOf<ImageBitmap?>(null) }
                        LaunchedEffect(item.blobId, state.vaultLocked) {
                            thumbBitmap = if (state.vaultLocked) {
                                null
                            } else {
                                withContext(Dispatchers.IO) {
                                    runCatching {
                                        loadThumbnail(item.blobId)?.let { bytes ->
                                            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
                                        }
                                    }.getOrNull()
                                }
                            }
                        }
                        HairlineRow(onClick = { onOpenItem(idHex) }, dividerStart = 72.dp) {
                            val bmp = thumbBitmap
                            if (bmp != null) {
                                Image(
                                    bitmap = bmp,
                                    contentDescription = "Encrypted thumbnail",
                                    contentScale = ContentScale.Crop,
                                    modifier = Modifier.padding(end = 12.dp).size(44.dp).clip(GraphiteRadii.thumb),
                                )
                            } else {
                                Box(
                                    modifier = Modifier
                                        .padding(end = 12.dp)
                                        .size(44.dp)
                                        .clip(GraphiteRadii.thumb)
                                        .background(MaterialTheme.colorScheme.surfaceVariant),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Icon(
                                        if (item.mimeType.startsWith("image/")) Icons.Filled.Image else Icons.Filled.Description,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(20.dp),
                                    )
                                }
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    item.filename,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                )
                                Spacer(Modifier.height(1.dp))
                                Text(
                                    "${formatFileSize(item.plainSizeBytes)} · ${friendlyType(item.mimeType)}",
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                )
                            }
                            if (item.mimeType.startsWith("image/")) {
                                GraphiteIconButton(
                                    icon = Icons.Filled.Visibility,
                                    contentDescription = "View ${item.filename}",
                                    onClick = { onOpenViewer(item.blobId) },
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    iconSize = 20.dp,
                                )
                            }
                            GraphiteIconButton(
                                icon = Icons.Filled.Delete,
                                contentDescription = "Delete ${item.filename}",
                                onClick = { deleteTarget = idHex to item.filename },
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                iconSize = 20.dp,
                            )
                        }
                    }
                    if (state.items.isEmpty()) {
                        item {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 64.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Icon(
                                    Icons.Filled.FolderOpen,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                                    modifier = Modifier.size(40.dp),
                                )
                                Spacer(Modifier.height(12.dp))
                                Text("No files yet", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    "Files you add stay encrypted on your phone.",
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontSize = 13.sp,
                                    textAlign = TextAlign.Center,
                                )
                            }
                        }
                    }
                }
                SquareButton(
                    "Import file",
                    onClick = { safLauncher.launch(arrayOf("*/*")) },
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.FileUpload,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                )
            }
            state.statusMessage?.let {
                Text(
                    it,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }
        }
    }
}

private fun formatFileSize(bytes: Long): String = when {
    bytes >= 1_048_576L -> "%.1f MB".format(bytes / 1_048_576.0)
    bytes >= 1024L -> "%.0f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}

private fun friendlyType(mime: String): String = when {
    mime.startsWith("image/") -> "Photo"
    mime.startsWith("video/") -> "Video"
    mime.startsWith("audio/") -> "Audio"
    mime == "application/pdf" -> "PDF"
    mime.startsWith("text/") -> "Text"
    else -> "File"
}

@Composable
fun VaultFolderScreen(scope: Int, folderId: String, onBack: () -> Unit) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar(if (folderId.isBlank() || folderId == "/") "Files" else folderId, onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .padding(16.dp),
        ) {
            Text(
                if (scope == 1) "Files in this folder are shared with your family." else "Only you can see files in this folder.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
fun VaultItemScreen(
    versionIdHex: String,
    onBack: () -> Unit,
    onOpenViewer: (String) -> Unit,
    onExportFile: suspend (Uri) -> Result<Long> = { Result.failure(IllegalStateException("Export unavailable")) },
    unlockThen: (String, () -> Unit, () -> Unit) -> Unit = { _, onReady, _ -> onReady() },
) {
    var exportStatus by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("*/*"),
    ) { uri ->
        if (uri != null) {
            unlockThen(
                "Unlock to export file",
                {
                    exportStatus = "Exporting…"
                    scope.launch {
                        val r = onExportFile(uri)
                        exportStatus = r.fold(
                            onSuccess = { "Exported. A copy is saved where you chose." },
                            onFailure = { "Export failed: ${it.message?.take(100)}" },
                        )
                    }
                },
                { exportStatus = "Unlock cancelled — file was not exported." },
            )
        }
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("File details", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            Text("File ID", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            MonospaceText(versionIdHex)
            Spacer(Modifier.height(16.dp))
            Text(
                "Older versions of this file are kept. Saving changes makes a new version without erasing earlier ones.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(16.dp))
            SquareButton(
                "Open",
                onClick = { onOpenViewer(versionIdHex) },
                style = SquareButtonStyle.Accent,
                icon = Icons.AutoMirrored.Filled.OpenInNew,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            SquareButton(
                "Export a copy…",
                onClick = { exportLauncher.launch("vault-export") },
                icon = Icons.Filled.FileDownload,
                modifier = Modifier.fillMaxWidth(),
            )
            exportStatus?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                "Exported copies are not protected by SVAKA and will not disappear on a timer.",
                color = GraphiteColors.Warning,
                fontSize = 12.sp,
            )
        }
    }
}

@Composable
fun ViewerScreen(
    blobId: String,
    lockState: AppLockState,
    onClose: () -> Unit,
    openPlaintextForBlob: (String) -> java.io.InputStream? = { null },
    thumbnailCache: com.svaka.messenger.vault.media.EncryptedThumbnailCache? = null,
    openPdfViewer: (String) -> PdfViewerSession? = { null },
) {
    var bitmap by remember(blobId) { mutableStateOf<android.graphics.Bitmap?>(null) }
    var pdfSession by remember(blobId) { mutableStateOf<PdfViewerSession?>(null) }
    var currentPage by remember(blobId) { mutableIntStateOf(0) }
    var totalPages by remember(blobId) { mutableIntStateOf(0) }
    var loadFailed by remember(blobId) { mutableStateOf(false) }

    // Close viewer + FDs immediately when vault/app lock triggers (Algorithm F, route guard);
    // decoded bitmap and PdfViewerSession live only in RAM and are closed on lock/dispose.
    LaunchedEffect(lockState) {
        if (lockState != AppLockState.FULLY_UNLOCKED) {
            bitmap?.recycle()
            bitmap = null
            runCatching { pdfSession?.close() }
            pdfSession = null
            onClose()
        }
    }

    LaunchedEffect(blobId, lockState) {
        if (lockState != AppLockState.FULLY_UNLOCKED) return@LaunchedEffect
        loadFailed = false
        val isPdf = withContext(Dispatchers.IO) {
            runCatching {
                openPlaintextForBlob(blobId)?.use { ins ->
                    val magic = ByteArray(5)
                    var read = 0
                    while (read < 5) {
                        val n = ins.read(magic, read, 5 - read)
                        if (n <= 0) break
                        read += n
                    }
                    read == 5 && String(magic, Charsets.US_ASCII) == "%PDF-"
                } ?: false
            }.getOrDefault(false)
        }

        if (isPdf) {
            val session = withContext(Dispatchers.IO) { runCatching { openPdfViewer(blobId) }.getOrNull() }
            if (session == null || session.pageCount <= 0) {
                runCatching { session?.close() }
                loadFailed = true
            } else {
                pdfSession = session
                totalPages = session.pageCount
                currentPage = 0
            }
            return@LaunchedEffect
        }

        val decoded = withContext(Dispatchers.IO) {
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
                    val bounds = BitmapFactory.Options().apply {
                        inJustDecodeBounds = true
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, this)
                    }
                    var sample = 1
                    while (
                        (bounds.outWidth > 0 && bounds.outWidth / sample > 4096) ||
                        (bounds.outHeight > 0 && bounds.outHeight / sample > 4096)
                    ) {
                        sample *= 2
                    }
                    val opts = BitmapFactory.Options().apply { inSampleSize = sample }
                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
                }
            }.getOrNull()
        }
        if (lockState != AppLockState.FULLY_UNLOCKED) return@LaunchedEffect
        bitmap = decoded
        loadFailed = decoded == null
        // Cache a small encrypted thumbnail (RAM-keyed, cleared on lock) for list previews.
        if (decoded != null && thumbnailCache != null && lockState == AppLockState.FULLY_UNLOCKED) {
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

    LaunchedEffect(pdfSession, currentPage, lockState) {
        val session = pdfSession ?: return@LaunchedEffect
        if (lockState != AppLockState.FULLY_UNLOCKED) return@LaunchedEffect
        val rendered = withContext(Dispatchers.IO) {
            runCatching { session.renderPage(currentPage, 1240, 1754) }.getOrNull()
        }
        if (rendered != null) {
            val prev = bitmap
            bitmap = rendered
            if (prev != null && prev != rendered) prev.recycle()
        } else {
            loadFailed = true
        }
    }

    DisposableEffect(blobId) {
        onDispose {
            bitmap?.recycle()
            bitmap = null
            runCatching { pdfSession?.close() }
            pdfSession = null
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar(if (pdfSession != null) "Document" else "Photo", onBack = onClose) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .padding(vertical = 8.dp),
        ) {
            if (pdfSession != null && totalPages > 0) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SquareButton(
                        "Previous",
                        onClick = { if (currentPage > 0) currentPage-- },
                        enabled = currentPage > 0,
                        icon = Icons.AutoMirrored.Filled.KeyboardArrowLeft,
                    )
                    Text(
                        "Page ${currentPage + 1} / $totalPages",
                        color = MaterialTheme.colorScheme.onSurface,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.weight(1f),
                    )
                    SquareButton(
                        "Next",
                        onClick = { if (currentPage + 1 < totalPages) currentPage++ },
                        enabled = currentPage + 1 < totalPages,
                        icon = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    )
                }
            }
            val current = bitmap
            if (current != null) {
                Image(
                    bitmap = current.asImageBitmap(),
                    contentDescription = if (pdfSession != null) "Document page" else "Photo",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.padding(16.dp).fillMaxWidth().weight(1f, fill = false),
                )
            } else {
                FlatPanel(modifier = Modifier.padding(16.dp).fillMaxWidth()) {
                    Text(
                        if (loadFailed) {
                            "Can't open this file. It may be unsupported, or the vault is locked."
                        } else {
                            "Opening…"
                        },
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 13.sp,
                    )
                }
            }
            Text(
                "Closes automatically when SVAKA locks. Nothing is saved to your phone.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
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
    onCreateBackup: suspend (Uri, ByteArray) -> Result<Long>,
    onRestoreBackup: suspend (Uri, ByteArray) -> Result<Long>,
    onExportRecoveryKit: suspend (Uri, ByteArray) -> Result<Long> = { _, _ ->
        Result.failure(IllegalStateException("Recovery Kit export unavailable"))
    },
    unlockThen: (String, () -> Unit, () -> Unit) -> Unit = { _, onReady, _ -> onReady() },
) {
    var passphrase by remember { mutableStateOf("") }
    var status by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    fun runAction(uri: Uri, action: suspend (Uri, ByteArray) -> Result<Long>, label: String) {
        val pass = passphrase.toByteArray(Charsets.UTF_8)
        if (pass.size < 12) {
            status = "Backup passphrase must be at least 12 characters"
            pass.fill(0)
            return
        }
        unlockThen(
            if (label == "Backup") "Unlock to create backup" else "Unlock to restore backup",
            {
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
                        onSuccess = { if (label == "Backup") "Backup created." else "Restore complete." },
                        onFailure = { "$label failed: ${it.message?.take(100)}" },
                    )
                }
            },
            {
                pass.fill(0)
                status = "Unlock cancelled — $label was not run."
            },
        )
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
                unlockThen(
                    "Unlock to export Recovery Kit",
                    {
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
                                onSuccess = { "Recovery Kit exported. Store it offline and never share the passphrase." },
                                onFailure = { "Recovery Kit export failed: ${it.message?.take(100)}" },
                            )
                        }
                    },
                    {
                        pass.fill(0)
                        status = "Unlock cancelled — Recovery Kit was not exported."
                    },
                )
            }
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Backup & restore", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            Text(
                "Protected with your passphrase. Keep the file offline — if you lose the passphrase, the backup cannot be recovered. Restoring never undoes a removed phone.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 13.sp,
            )
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it.take(256) },
                label = { Text("Backup passphrase (at least 12 characters)") },
                visualTransformation = PasswordVisualTransformation(),
                shape = GraphiteRadii.field,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(16.dp))
            SquareButton(
                if (busy) "Working…" else "Create encrypted backup",
                onClick = { createLauncher.launch("svaka-backup.svbackup") },
                enabled = !busy,
                icon = Icons.Filled.Backup,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            SquareButton(
                "Restore from backup file",
                onClick = { restoreLauncher.launch(arrayOf("*/*")) },
                enabled = !busy,
                icon = Icons.Filled.SettingsBackupRestore,
                modifier = Modifier.fillMaxWidth(),
            )
            status?.let {
                Spacer(Modifier.height(16.dp))
                Text(it, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
            }
            Spacer(Modifier.height(24.dp))
            Text("Family Recovery Kit", color = MaterialTheme.colorScheme.primary, fontSize = 14.sp)
            Spacer(Modifier.height(8.dp))
            Text(
                "A backup file that lets you recover the family if every admin phone is lost. Export it once during setup, protect it with a strong passphrase, and keep it somewhere safe offline.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 13.sp,
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = kitPassphrase,
                onValueChange = { kitPassphrase = it.take(256) },
                label = { Text("Recovery Kit passphrase (at least 12 characters)") },
                visualTransformation = PasswordVisualTransformation(),
                shape = GraphiteRadii.field,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            SquareButton(
                "Export Family Recovery Kit",
                onClick = { kitLauncher.launch("svaka-recovery-kit.svkrec") },
                enabled = !busy,
                icon = Icons.Filled.Save,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
fun UsbSyncScreen(
    onBack: () -> Unit,
    onExportBundle: suspend (Uri) -> Result<Long>,
    onImportBundle: suspend (Uri) -> Result<Int>,
    unlockThen: (String, () -> Unit, () -> Unit) -> Unit = { _, onReady, _ -> onReady() },
) {
    var status by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        if (uri != null) {
            unlockThen(
                "Unlock to export offline bundle",
                {
                    busy = true
                    status = "Exporting…"
                    scope.launch {
                        val r = onExportBundle(uri)
                        busy = false
                        status = r.fold(
                            onSuccess = { "Exported. Copy the file to a USB drive or SD card, then import it on another family phone." },
                            onFailure = { "Export failed: ${it.message?.take(120)}" },
                        )
                    }
                },
                { status = "Unlock cancelled — nothing was exported." },
            )
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            unlockThen(
                "Unlock to import offline bundle",
                {
                    busy = true
                    status = "Checking and importing…"
                    scope.launch {
                        val r = onImportBundle(uri)
                        busy = false
                        status = r.fold(
                            onSuccess = { if (it == 0) "Everything is already up to date." else "Imported $it new item(s)." },
                            onFailure = { "Import failed: ${it.message?.take(120)}" },
                        )
                    }
                },
                { status = "Unlock cancelled — nothing was imported." },
            )
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Offline sync (USB)", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            Text(
                "Share messages and files offline with a USB drive or local storage.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 13.sp,
            )
            Spacer(Modifier.height(16.dp))
            SquareButton(
                text = if (busy) "Working…" else "Export offline bundle",
                onClick = { exportLauncher.launch("svaka-sync.svsync") },
                enabled = !busy,
                style = SquareButtonStyle.Accent,
                icon = Icons.Filled.FileUpload,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            SquareButton(
                text = if (busy) "Working…" else "Import from USB",
                onClick = { importLauncher.launch(arrayOf("*/*")) },
                enabled = !busy,
                icon = Icons.Filled.FileDownload,
                modifier = Modifier.fillMaxWidth(),
            )
            status?.let {
                Spacer(Modifier.height(16.dp))
                FlatPanel(modifier = Modifier.fillMaxWidth()) {
                    Text(it, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                }
            }
        }
    }
}

@Composable
fun AdminRecoveryScreen(
    onBack: () -> Unit,
    onOpenBackup: () -> Unit,
    onOpenScan: () -> Unit,
    onImportKitCode: suspend (String, ByteArray) -> Result<String>,
    onImportKitUri: suspend (Uri, ByteArray) -> Result<String>,
    unlockThen: (String, () -> Unit, () -> Unit) -> Unit = { _, onReady, _ -> onReady() },
) {
    val context = LocalContext.current
    val activity = remember(context) { context.findActivity() }
    DisposableEffect(activity) {
        if (secureFlagsEnabled) activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { /* FLAG_SECURE is managed by SecureFlagEffect on route changes */ }
    }

    var kitCode by remember { mutableStateOf("") }
    var kitPassphrase by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    val openKitLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val pass = kitPassphrase.toByteArray(Charsets.UTF_8)
        if (pass.size < 12) {
            status = "Enter the Recovery Kit passphrase (12+ characters) first."
            pass.fill(0)
            return@rememberLauncherForActivityResult
        }
        unlockThen(
            "Unlock to import Recovery Kit",
            {
                busy = true
                scope.launch {
                    val res = try {
                        onImportKitUri(uri, pass)
                    } finally {
                        pass.fill(0)
                    }
                    busy = false
                    kitPassphrase = ""
                    status = res.fold(
                        onSuccess = { it },
                        onFailure = { "Recovery Kit import failed: ${it.message?.take(120)}" },
                    )
                }
            },
            {
                pass.fill(0)
                status = "Unlock cancelled — Recovery Kit was not imported."
            },
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Admin recovery", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            Text(
                "Recover admin access if all admin phones were lost. You need your Recovery Kit file and its passphrase.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 13.sp,
            )
            Spacer(Modifier.height(12.dp))
            FlatPanel(modifier = Modifier.fillMaxWidth()) {
                Text("Step 1 — Set up this phone (only if it is new)", color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp)
                Spacer(Modifier.height(8.dp))
                SquareButton(
                    "Restore from a backup",
                    onClick = onOpenBackup,
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.Backup,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                SquareButton(
                    "Scan invite QR from an existing device",
                    onClick = onOpenScan,
                    icon = Icons.Filled.QrCodeScanner,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            Spacer(Modifier.height(16.dp))
            FlatPanel(modifier = Modifier.fillMaxWidth()) {
                Text("Step 2 — Verify Family Recovery Kit & start succession", color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = kitPassphrase,
                    onValueChange = { kitPassphrase = it.take(256) },
                    label = { Text("Recovery Kit passphrase (at least 12 characters)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = GraphiteRadii.field,
                    colors = settingsFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = kitCode,
                    onValueChange = { kitCode = it },
                    label = { Text("Printed Recovery Kit code (optional)") },
                    maxLines = 3,
                    shape = GraphiteRadii.field,
                    colors = settingsFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                SquareButton(
                    text = if (busy) "Verifying…" else "Verify entered code",
                    onClick = {
                        val pass = kitPassphrase.toByteArray(Charsets.UTF_8)
                        if (pass.size < 12) {
                            status = "Recovery Kit passphrase must be at least 12 characters."
                            pass.fill(0)
                            return@SquareButton
                        }
                        unlockThen(
                            "Unlock to import Recovery Kit",
                            {
                                busy = true
                                scope.launch {
                                    val res = try {
                                        onImportKitCode(kitCode, pass)
                                    } finally {
                                        pass.fill(0)
                                    }
                                    busy = false
                                    kitPassphrase = ""
                                    status = res.fold(
                                        onSuccess = { it },
                                        onFailure = { "Recovery Kit verification failed: ${it.message?.take(120)}" },
                                    )
                                }
                            },
                            {
                                pass.fill(0)
                                status = "Unlock cancelled — Recovery Kit was not imported."
                            },
                        )
                    },
                    enabled = !busy && kitCode.isNotBlank(),
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.VerifiedUser,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                SquareButton(
                    text = if (busy) "Verifying…" else "Choose Recovery Kit file…",
                    onClick = { openKitLauncher.launch(arrayOf("*/*")) },
                    enabled = !busy,
                    icon = Icons.Filled.FolderOpen,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            status?.let {
                Spacer(Modifier.height(12.dp))
                FlatPanel(borderColor = GraphiteColors.Warning, modifier = Modifier.fillMaxWidth()) {
                    Text(it, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                }
            }
        }
    }
}

@Composable
fun FamilyScreen(
    vm: FamilyViewModel,
    onOpenDevice: (String) -> Unit,
    onInvite: () -> Unit,
    onSecurityCenter: () -> Unit,
    onNavigateTab: (String) -> Unit,
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val layoutDirection = LocalLayoutDirection.current
    LaunchedEffect(Unit) { vm.refresh() }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Family") },
        bottomBar = { MainBottomTabs(current = "family", onSelect = onNavigateTab) },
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
                SquareButton(
                    "Invite member",
                    onClick = onInvite,
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.PersonAdd,
                    modifier = Modifier.weight(1f),
                )
                SquareButton(
                    "Security Center",
                    onClick = onSecurityCenter,
                    icon = Icons.Filled.VerifiedUser,
                    modifier = Modifier.weight(1f),
                )
            }
            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(bottom = innerPadding.calculateBottomPadding()),
            ) {
                items(state.entries) { entry ->
                    val roleLabel = when (entry.member.role) {
                        MemberRole.FOUNDING_ADMIN.wire -> "Founding admin"
                        MemberRole.CO_ADMIN.wire -> "Co-admin"
                        else -> "Member"
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Filled.Person,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "${entry.member.displayName} · $roleLabel",
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Medium,
                            fontSize = 14.sp,
                        )
                    }
                    for (dev in entry.devices) {
                        val hex = dev.deviceId.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }
                        HairlineRow(onClick = { onOpenDevice(hex) }) {
                            Icon(
                                Icons.Filled.PhoneAndroid,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(22.dp),
                            )
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                MonospaceText("Phone ${hex.take(8)}…", color = MaterialTheme.colorScheme.onSurface)
                                val levelLabel = when (dev.securityLevel) {
                                    2 -> "Extra-secure chip protection"
                                    1 -> "Protected by phone hardware"
                                    else -> "Basic protection"
                                }
                                Text(levelLabel, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                            }
                            StatusChip(if (dev.status == 1) "Active" else "Revoked", if (dev.status == 1) StatusLevel.VERIFIED else StatusLevel.DANGER)
                        }
                    }
                }
                if (state.entries.isEmpty()) {
                    item {
                        Text(
                            "No family members yet. Invite someone to get started.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun DeviceDetailScreen(
    deviceIdHex: String,
    onRevokeConfirmed: (targetDeviceHex: String) -> Unit,
    onBack: () -> Unit,
    statusMessage: String? = null,
) {
    var showDialog by remember { mutableStateOf(false) }
    if (showDialog) {
        AlertDialog(
            onDismissRequest = { showDialog = false },
            title = { Text("Revoke this device?") },
            text = {
                Text(
                    "Revokes ONLY this phone/tablet. The person's other devices keep working. " +
                        "This phone is removed from your family chats and stops receiving messages and calls. " +
                        "Data already decrypted on that phone cannot be wiped remotely.",
                )
            },
            confirmButton = {
                SquareButton(
                    "Revoke this device",
                    onClick = {
                        showDialog = false
                        onRevokeConfirmed(deviceIdHex)
                    },
                    style = SquareButtonStyle.Destructive,
                    icon = Icons.Filled.Delete,
                )
            },
            dismissButton = { SquareButton("Keep device", onClick = { showDialog = false }) },
        )
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Device details", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            Text("Device ID", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            MonospaceText(deviceIdHex)
            Spacer(Modifier.height(16.dp))
            SquareButton(
                "Revoke this device",
                onClick = { showDialog = true },
                style = SquareButtonStyle.Destructive,
                icon = Icons.Filled.Delete,
                modifier = Modifier.fillMaxWidth(),
            )
            statusMessage?.let { msg ->
                Spacer(Modifier.height(12.dp))
                FlatPanel(
                    borderColor = if (msg.contains("revoked", ignoreCase = true)) GraphiteColors.Verified else GraphiteColors.Warning,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(msg, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                }
            }
        }
    }
}

@Composable
fun SecurityCenterScreen(vm: SecurityCenterViewModel, onBack: (() -> Unit)? = null, onNavigateTab: (String) -> Unit) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val layoutDirection = LocalLayoutDirection.current
    LaunchedEffect(Unit) { vm.refresh() }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Security Center", onBack = onBack) },
        bottomBar = { MainBottomTabs(current = "security_center", onSelect = onNavigateTab) },
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    top = innerPadding.calculateTopPadding(),
                    start = innerPadding.calculateStartPadding(layoutDirection),
                    end = innerPadding.calculateEndPadding(layoutDirection),
                ),
            contentPadding = PaddingValues(bottom = innerPadding.calculateBottomPadding()),
        ) {
            item {
                FlatPanel(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Filled.VerifiedUser,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "Security overview",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    for (line in state.postureLines) {
                        Text(
                            "• $line",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(vertical = 2.dp),
                        )
                    }
                }
            }
            item {
                Row(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "New alerts: ${state.unacknowledged.size}",
                        color = if (state.unacknowledged.isNotEmpty()) GraphiteColors.Warning else GraphiteColors.Verified,
                        modifier = Modifier.weight(1f),
                    )
                    if (state.unacknowledged.isNotEmpty()) {
                        SquareButton("Review all", onClick = vm::acknowledgeAllUnacknowledged, icon = Icons.Filled.DoneAll)
                    }
                }
            }
            items(state.unacknowledged, key = { "unack_" + it.eventId.joinToString("") { b -> "%02x".format(b) } }) { ev ->
                HairlineRow {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(eventLabel(ev.eventType), color = GraphiteColors.Warning)
                        MonospaceText(java.text.DateFormat.getDateTimeInstance().format(java.util.Date(ev.occurredAtMs)))
                    }
                    SquareButton("Acknowledge", onClick = { vm.acknowledge(ev.eventId) }, icon = Icons.Filled.Check)
                }
            }
            item {
                Text("Activity history", color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.padding(12.dp))
            }
            items(state.recent, key = { "ev_" + it.eventId.joinToString("") { b -> "%02x".format(b) } }) { ev ->
                HairlineRow {
                    Column {
                        Text(eventLabel(ev.eventType), color = MaterialTheme.colorScheme.onSurface)
                        MonospaceText(
                            java.text.DateFormat.getDateTimeInstance().format(java.util.Date(ev.occurredAtMs)) +
                                if (ev.acknowledgedAtMs != null) " · reviewed" else " · NEW",
                        )
                    }
                }
            }
        }
    }
}

private fun eventLabel(type: Int): String = when (SecurityEventType.entries.firstOrNull { it.wire == type }) {
    SecurityEventType.DEVICE_ADDED -> "New phone added"
    SecurityEventType.DEVICE_REVOKED -> "Phone removed"
    SecurityEventType.MEMBER_REMOVED -> "Member removed"
    SecurityEventType.ADMIN_PROMOTED -> "New co-admin"
    SecurityEventType.ADMIN_DEMOTED -> "Co-admin removed"
    SecurityEventType.INVITE_FAILED -> "Invite failed"
    SecurityEventType.INVITE_CONSUMED -> "Invite used"
    SecurityEventType.ADMIN_RECOVERY_SUCCESSION -> "Admin recovery completed"
    SecurityEventType.LOCAL_WIPE -> "This phone was wiped"
    SecurityEventType.KEY_CHANGED -> "Security key changed"
    SecurityEventType.CRL_STALE_WARNING -> "Security check list is out of date"
    SecurityEventType.QUORUM_POLICY_CHANGED -> "Family approval rule changed"
    SecurityEventType.SELF_LEAVE -> "Member left family"
    SecurityEventType.PANIC_LOCK_TRIGGERED -> "Emergency lock used"
    null -> "Security event"
}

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
    val state by vm.uiState.collectAsStateWithLifecycle()
    var ntfyInput by remember(state.ntfyDistributorUrl) { mutableStateOf(state.ntfyDistributorUrl) }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Settings", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState()),
        ) {
            SettingsSectionHeader("Appearance")
            SettingsToggleRow(
                label = "OLED black: ${if (state.oledBlack) "ON" else "OFF"}",
                checked = state.oledBlack,
                icon = Icons.Filled.DarkMode,
                onChange = { vm.setOledBlack(!state.oledBlack) },
            )
            SettingsToggleRow(
                label = "Amber accent: ${if (state.amberAccent) "ON" else "OFF"}",
                checked = state.amberAccent,
                icon = Icons.Filled.Palette,
                onChange = { vm.setAmberAccent(!state.amberAccent) },
            )

            SettingsSectionHeader("Privacy defaults")
            SettingsToggleRow(
                label = "Read receipts",
                checked = state.readReceiptsDefault,
                icon = Icons.Filled.DoneAll,
                onChange = { vm.setReadReceiptsDefault(!state.readReceiptsDefault) },
            )
            SettingsToggleRow(
                label = "Typing indicators",
                checked = state.typingIndicatorsDefault,
                icon = Icons.Filled.Edit,
                onChange = { vm.setTypingDefault(!state.typingIndicatorsDefault) },
            )
            Text(
                "Typing status updates at most every ${vm.typingThrottleMs / 1000} s",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )

            SettingsSectionHeader("App lock")
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                SquareButton(
                    "Standard",
                    onClick = { onRequestBiometric("Change to Standard mode") { ok -> vm.setLockMode(LockMode.STANDARD, ok) } },
                    style = if (state.lockMode == LockMode.STANDARD) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                    icon = Icons.Filled.LockOpen,
                    modifier = Modifier.weight(1f),
                )
                SquareButton(
                    "Strict",
                    onClick = { onRequestBiometric("Switch to Strict lock") { ok -> vm.setLockMode(LockMode.STRICT, ok) } },
                    style = if (state.lockMode == LockMode.STRICT) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                    icon = Icons.Filled.Lock,
                    modifier = Modifier.weight(1f),
                )
            }
            Text(
                "When locked, SVAKA closes the encrypted database and keeps new messages encrypted until you unlock.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )

            SettingsSectionHeader("Backup & storage")
            SettingsLinkRow("Backup & restore", Icons.Filled.Backup, onBackup)
            SettingsLinkRow("Offline sync (USB)", Icons.Filled.Usb, onOfflineSync)
            Text(
                storageInfo,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
            )

            SettingsSectionHeader("Notifications & connection")
            OutlinedTextField(
                value = ntfyInput,
                onValueChange = { ntfyInput = it },
                label = { Text("Notification service address (https://…)") },
                singleLine = true,
                shape = GraphiteRadii.field,
                colors = settingsFieldColors(),
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            )
            Spacer(Modifier.height(6.dp))
            SquareButton(
                "Save address",
                onClick = { onRequestBiometric("Change network settings") { ok -> vm.setNtfyUrl(ntfyInput, ok) } },
                icon = Icons.Filled.Save,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            )

            SettingsSectionHeader("About & help")
            SettingsLinkRow("Help guide", Icons.AutoMirrored.Filled.HelpOutline, onOfflineHelp)
            SettingsLinkRow("About & licenses", Icons.Filled.Info, onLicenses)
            Text(
                nativeInfo,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
            )
            state.message?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = GraphiteColors.Warning, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 16.dp))
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun SettingsSectionHeader(title: String) {
    Text(
        title,
        color = MaterialTheme.colorScheme.primary,
        fontSize = 13.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp),
    )
}

@Composable
private fun SettingsToggleRow(
    label: String,
    checked: Boolean,
    icon: ImageVector,
    onChange: () -> Unit,
) {
    HairlineRow(onClick = onChange) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(12.dp))
        Text(label, color = MaterialTheme.colorScheme.onSurface, fontSize = 15.sp, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = { onChange() })
    }
}

@Composable
private fun SettingsLinkRow(label: String, icon: ImageVector, onClick: () -> Unit) {
    HairlineRow(onClick = onClick) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(12.dp))
        Text(label, color = MaterialTheme.colorScheme.onSurface, fontSize = 15.sp, modifier = Modifier.weight(1f))
    }
}

@Composable
fun AssetDocumentScreen(title: String, assetPath: String, onBack: () -> Unit) {
    val context = LocalContext.current
    var content by remember(assetPath) { mutableStateOf("Loading…") }
    LaunchedEffect(assetPath) {
        content = withContext(Dispatchers.IO) {
            runCatching {
                context.assets.open(assetPath).use { String(it.readBytes(), Charsets.UTF_8) }
            }.getOrDefault("Document not found in app assets: $assetPath")
        }
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar(title, onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            val doc = remember(content) { parsePlainDoc(content) }
            if (doc == null) {
                // Long legal notices (licenses) stay as one plain text block.
                Text(content, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, fontFamily = FontFamily.SansSerif)
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    doc.forEach { block ->
                        when (block) {
                            is DocBlock.Heading -> Text(
                                block.text,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 19.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            is DocBlock.Subheading -> Text(
                                block.text,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            is DocBlock.Body -> Text(
                                block.text,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 14.sp,
                                lineHeight = 21.sp,
                            )
                            is DocBlock.Bullet -> Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    if (block.marker.isBlank()) "•" else block.marker,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontSize = 14.sp,
                                    lineHeight = 21.sp,
                                )
                                Text(
                                    block.text,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontSize = 14.sp,
                                    lineHeight = 21.sp,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private sealed interface DocBlock {
    data class Heading(val text: String) : DocBlock

    data class Subheading(val text: String) : DocBlock

    data class Body(val text: String) : DocBlock

    data class Bullet(val marker: String, val text: String) : DocBlock
}

private fun parsePlainDoc(content: String): List<DocBlock>? {
    if (content.length > 20_000) return null
    val out = mutableListOf<DocBlock>()
    val paragraph = StringBuilder()

    fun flushParagraph() {
        if (paragraph.isNotBlank()) {
            out += DocBlock.Body(cleanInline(paragraph.toString().trim()))
            paragraph.clear()
        }
    }
    for (raw in content.lines()) {
        val line = raw.trim()
        when {
            line.startsWith("## ") -> {
                flushParagraph()
                out += DocBlock.Subheading(cleanInline(line.removePrefix("## ")))
            }
            line.startsWith("# ") -> {
                flushParagraph()
                out += DocBlock.Heading(cleanInline(line.removePrefix("# ")))
            }
            line.isEmpty() -> flushParagraph()
            line.startsWith("- ") -> {
                flushParagraph()
                out += DocBlock.Bullet("•", cleanInline(line.removePrefix("- ")))
            }
            Regex("^\\d+\\.\\s+.*").matches(line) -> {
                flushParagraph()
                val marker = line.substringBefore(' ')
                out += DocBlock.Bullet(marker, cleanInline(line.substringAfter(' ').trim()))
            }
            else -> {
                if (paragraph.isNotEmpty()) paragraph.append(' ')
                paragraph.append(line)
            }
        }
    }
    flushParagraph()
    return out
}

private fun cleanInline(text: String): String = text
    .replace("**", "")
    .replace("`", "")
    .replace("\u2028", " ")
