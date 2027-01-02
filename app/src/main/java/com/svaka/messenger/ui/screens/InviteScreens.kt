package com.svaka.messenger.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.ui.components.FlatPanel
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.components.StatusChip
import com.svaka.messenger.ui.components.StatusLevel
import com.svaka.messenger.ui.findActivity
import com.svaka.messenger.ui.qr.QrBitmapEncoder
import com.svaka.messenger.ui.qr.QrPayloadCodec
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.viewmodel.InviteViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

@Composable
private fun inviteFieldColors() = com.svaka.messenger.ui.components.svakaTextFieldColors()

@Composable
fun InviteCreateScreen(
    vm: InviteViewModel,
    onRequestBiometric: (String, (Boolean) -> Unit) -> Unit,
    onShowSas: () -> Unit,
    onBack: () -> Unit,
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    DisposableEffect(Unit) {
        onDispose { /* leaving screen without consuming handled by cancel button / timer */ }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            GraphiteTopBar(
                title = "Invite to family",
                onBack = {
                    vm.cancelAndBurn()
                    onBack()
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            if (!state.inviteReady) {
                Text("Who is this invite for?", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp)
                Spacer(Modifier.height(8.dp))
                SquareButton(
                    "New person joining the family",
                    onClick = { vm.chooseMode(InviteMode.NEW_MEMBER, null) },
                    style = if (state.mode == InviteMode.NEW_MEMBER) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                    icon = Icons.Filled.PersonAdd,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    "Adding a phone for someone already in the family? Enter their member code:",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp,
                )
                var memberHex by remember { mutableStateOf("") }
                OutlinedTextField(
                    value = memberHex,
                    onValueChange = { memberHex = it.take(32) },
                    label = { Text("Member code from their profile") },
                    singleLine = true,
                    shape = com.svaka.messenger.ui.theme.GraphiteRadii.field,
                    colors = inviteFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                SquareButton(
                    "Add device for existing member",
                    onClick = {
                        val bytes = hexToBytes(memberHex)
                        vm.chooseMode(InviteMode.ADD_DEVICE_FOR_MEMBER, bytes)
                    },
                    style = if (state.mode == InviteMode.ADD_DEVICE_FOR_MEMBER) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                    icon = Icons.Filled.PhoneAndroid,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (state.mode == InviteMode.NEW_MEMBER) {
                    Spacer(Modifier.height(12.dp))
                    Text(
                        "Their role in the family:",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 13.sp,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SquareButton(
                            "Member",
                            onClick = { vm.selectRole(MemberRole.MEMBER) },
                            style = if (state.role == MemberRole.MEMBER) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                            icon = Icons.Filled.Person,
                        )
                        SquareButton(
                            "Co-admin",
                            onClick = { vm.selectRole(MemberRole.CO_ADMIN) },
                            style = if (state.role == MemberRole.CO_ADMIN) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                            icon = Icons.Filled.AdminPanelSettings,
                        )
                    }
                }
                Spacer(Modifier.height(20.dp))
                SquareButton(
                    text = if (state.busy) "Creating…" else "Confirm and show QR",
                    onClick = { onRequestBiometric("Confirm to show invite QR") { ok -> vm.issueInviteAfterBiometric(ok) } },
                    enabled = !state.busy,
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.QrCode2,
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                StatusChip("Ready to scan", StatusLevel.VERIFIED)
                Spacer(Modifier.height(12.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(com.svaka.messenger.ui.theme.GraphiteRadii.card)
                        .background(Color.White)
                        .padding(16.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    val qrText = state.qrContent ?: ""
                    var bitmap by remember(qrText) { mutableStateOf<Bitmap?>(null) }
                    LaunchedEffect(qrText) {
                        bitmap = withContext(Dispatchers.Default) { QrBitmapEncoder.render(qrText, sizePx = 560) }
                    }
                    val bmp = bitmap
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Single-use invite QR code",
                            modifier = Modifier.aspectRatio(1f).fillMaxWidth(),
                        )
                    } else {
                        Text("Rendering QR…", color = Color.Black)
                    }
                }
                Spacer(Modifier.height(12.dp))
                // Isolated countdown composable: recomposition per second never touches QR Image above.
                InviteCountdownLabel(vm, modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(12.dp))
                Text(
                    "The other person scans this QR on their phone, then compare the six numbered words together — never approve from a chat screenshot alone.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                )
                Spacer(Modifier.height(12.dp))
                SquareButton(
                    "Compare 6 words",
                    onClick = onShowSas,
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.VerifiedUser,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                SquareButton(
                    "Cancel invite and close",
                    onClick = { vm.cancelAndBurn() },
                    style = SquareButtonStyle.Destructive,
                    icon = Icons.Filled.Close,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            state.notice?.let {
                Spacer(Modifier.height(12.dp))
                Text(it, color = if (state.nonceState == InviteState.CONSUMED) GraphiteColors.Verified else GraphiteColors.Warning)
            }
        }
    }
}

/** Owns its local 1s tick effect so parent QR composable never recomposes on timer ticks. */
@Composable
private fun InviteCountdownLabel(vm: InviteViewModel, modifier: Modifier = Modifier) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    LaunchedEffect(state.inviteIdHex, state.nonceState) {
        while (state.nonceState == InviteState.ACTIVE) {
            delay(1_000L)
            vm.tickMonotonic(System.currentTimeMillis() / 1000L)
        }
    }
    Text(
        "Expires in ${state.remainingSec} s (5 min max)",
        color = GraphiteColors.Warning,
        fontFamily = FontFamily.Monospace,
        modifier = modifier,
    )
}

@Composable
fun InviteSasScreen(
    vm: InviteViewModel,
    onFinished: () -> Unit,
    onConfirmMatch: (() -> Unit)? = null,
    onCancelOrMismatch: (() -> Unit)? = null,
    bridgeStatusText: String = "",
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    var showBurnConfirm by remember { mutableStateOf(false) }
    val isActive = state.nonceState == InviteState.ACTIVE || state.nonceState == null

    // Prevents accidental Back from silently abandoning an active SAS without burning nonce.
    androidx.activity.compose.BackHandler(enabled = isActive) {
        showBurnConfirm = true
    }

    if (showBurnConfirm) {
        AlertDialog(
            onDismissRequest = { showBurnConfirm = false },
            title = { Text("Cancel code verification?") },
            text = { Text("Leaving or choosing Mismatch cancels this invite. Ask the admin for a new QR code.") },
            confirmButton = {
                SquareButton(
                    "Cancel invite",
                    onClick = {
                        showBurnConfirm = false
                        (onCancelOrMismatch ?: vm::confirmSasMismatchOrBack).invoke()
                    },
                    style = SquareButtonStyle.Destructive,
                    icon = Icons.Filled.Close,
                )
            },
            dismissButton = {
                SquareButton("Keep comparing", onClick = { showBurnConfirm = false })
            },
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            GraphiteTopBar(
                title = "Verify 6 words",
                onBack = { if (isActive) showBurnConfirm = true else onFinished() },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            StatusChip(
                "Invite code",
                when (state.nonceState) {
                    InviteState.CONSUMED -> StatusLevel.VERIFIED
                    InviteState.BURNED, InviteState.EXPIRED -> StatusLevel.DANGER
                    else -> StatusLevel.WARNING
                },
            )
            Spacer(Modifier.height(16.dp))
            if (bridgeStatusText.isNotEmpty()) {
                Text(bridgeStatusText, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                Spacer(Modifier.height(6.dp))
            }
            Text("Check that both phones show the same words and numbers in the same order:", color = MaterialTheme.colorScheme.onSurface)
            Spacer(Modifier.height(12.dp))
            FlatPanel {
                if (state.sasWords.isEmpty()) {
                    Text(
                        "Words appear once both phones finish connecting.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    state.sasWords.forEachIndexed { i, word ->
                        Row(modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                            Text("%02d".format(i + 1), color = MaterialTheme.colorScheme.primary, fontFamily = FontFamily.Monospace, fontSize = 18.sp)
                            Text("  $word", color = MaterialTheme.colorScheme.onSurface, fontFamily = FontFamily.Monospace, fontSize = 20.sp)
                        }
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            if (isActive) {
                SquareButton(
                    "Codes match — finish joining",
                    onClick = { (onConfirmMatch ?: vm::confirmSasMatch).invoke() },
                    enabled = state.sasWords.size == 6,
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.Check,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                SquareButton(
                    "Codes do not match",
                    onClick = { (onCancelOrMismatch ?: vm::confirmSasMismatchOrBack).invoke() },
                    style = SquareButtonStyle.Destructive,
                    icon = Icons.Filled.Close,
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                Spacer(Modifier.height(8.dp))
                SquareButton("Done", onClick = onFinished, style = SquareButtonStyle.Accent, modifier = Modifier.fillMaxWidth())
            }
            state.notice?.let {
                Spacer(Modifier.height(12.dp))
                Text(it, color = GraphiteColors.Warning)
            }
        }
    }
}

@Composable
fun InviteScanScreen(
    onQrScanned: (ByteArray) -> Unit,
    onCancel: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val activity = remember(context) { context.findActivity() }
    var hasPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
        )
    }
    var showRationaleDialog by remember { mutableStateOf(false) }
    var permanentlyDenied by remember { mutableStateOf(false) }
    var requestedOnce by remember { mutableStateOf(false) }
    var cameraRef by remember { mutableStateOf<Camera?>(null) }
    var torchOn by remember { mutableStateOf(false) }
    var manualText by remember { mutableStateOf("") }
    var statusText by remember { mutableStateOf("Point camera at the admin's QR code") }
    val lastDecodeMs = remember { longArrayOf(0L) }

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        hasPermission = granted
        if (granted) {
            permanentlyDenied = false
            showRationaleDialog = false
            statusText = "Point camera at the admin's QR code"
        } else {
            val shouldShowRationale = activity != null &&
                ActivityCompat.shouldShowRequestPermissionRationale(activity, Manifest.permission.CAMERA)
            permanentlyDenied = !shouldShowRationale
            statusText = if (permanentlyDenied) {
                "Camera permission permanently denied — open App Settings to enable, or paste the invite code below."
            } else {
                "Camera permission denied — tap Enable camera or paste the invite code below."
            }
        }
    }

    fun requestCameraPermissionSafely() {
        val perm = Manifest.permission.CAMERA
        when {
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED -> {
                hasPermission = true
                permanentlyDenied = false
            }
            activity != null && ActivityCompat.shouldShowRequestPermissionRationale(activity, perm) -> {
                showRationaleDialog = true
            }
            else -> {
                permissionLauncher.launch(perm)
            }
        }
    }

    // Re-check runtime permission on resume (never rely on stale cached state after Settings return).
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                    PackageManager.PERMISSION_GRANTED
                hasPermission = granted
                if (granted) {
                    permanentlyDenied = false
                    showRationaleDialog = false
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(Unit) {
        if (!hasPermission && !requestedOnce) {
            requestedOnce = true
            requestCameraPermissionSafely()
        }
    }

    // Torch must turn OFF when leaving scanner/unbinding camera (FF-02).
    DisposableEffect(Unit) {
        onDispose {
            runCatching { cameraRef?.cameraControl?.enableTorch(false) }
            torchOn = false
        }
    }

    if (showRationaleDialog) {
        AlertDialog(
            onDismissRequest = { showRationaleDialog = false },
            title = { Text("Camera permission required") },
            text = { Text("SVAKA needs camera access to scan the admin's single-use invite QR code locally without internet.") },
            confirmButton = {
                SquareButton(
                    "Continue",
                    onClick = {
                        showRationaleDialog = false
                        permissionLauncher.launch(Manifest.permission.CAMERA)
                    },
                    style = SquareButtonStyle.Accent,
                )
            },
            dismissButton = {
                SquareButton("Cancel", onClick = { showRationaleDialog = false })
            },
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            GraphiteTopBar(
                title = "Scan invite QR",
                onBack = {
                    cameraRef?.let { c -> c.cameraControl.enableTorch(false) }
                    torchOn = false
                    onCancel()
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState()),
        ) {
            if (hasPermission) {
                Box(modifier = Modifier.fillMaxWidth().height(320.dp).background(Color.Black)) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { ctx ->
                            val previewView = PreviewView(ctx)
                            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                            cameraProviderFuture.addListener({
                                try {
                                    val provider = cameraProviderFuture.get()
                                    val preview = Preview.Builder().build().also { it.setSurfaceProvider(previewView.surfaceProvider) }
                                    val analysis = ImageAnalysis.Builder()
                                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                        .build()
                                    analysis.setAnalyzer(ContextCompat.getMainExecutor(ctx)) { imageProxy ->
                                        val now = android.os.SystemClock.elapsedRealtime()
                                        try {
                                            // Throttle decode attempts to ~10 fps max; always close ImageProxy in finally.
                                            if (now - lastDecodeMs[0] >= 100L) {
                                                lastDecodeMs[0] = now
                                                val result = decodeImageProxyQr(imageProxy)
                                                if (result != null) {
                                                    val inviteBytes = QrPayloadCodec.decodeInvitePayload(result)
                                                    if (inviteBytes != null) {
                                                        cameraRef?.cameraControl?.enableTorch(false)
                                                        onQrScanned(inviteBytes)
                                                    }
                                                }
                                            }
                                        } finally {
                                            imageProxy.close()
                                        }
                                    }
                                    val selector = CameraSelector.DEFAULT_BACK_CAMERA
                                    provider.unbindAll()
                                    val cam = provider.bindToLifecycle(lifecycleOwner, selector, preview, analysis)
                                    cameraRef = cam
                                } catch (_: Exception) {
                                    statusText = "Camera unavailable on this device — use manual paste below"
                                }
                            }, ContextCompat.getMainExecutor(ctx))
                            previewView
                        },
                    )
                }
                Row(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                    SquareButton(
                        text = if (torchOn) "Light off" else "Light on",
                        icon = Icons.Filled.FlashOn,
                        onClick = {
                            val cam = cameraRef
                            if (cam != null && cam.cameraInfo.hasFlashUnit()) {
                                val next = !torchOn
                                torchOn = next
                                cam.cameraControl.enableTorch(next)
                            } else {
                                statusText = "No flash unit on this camera"
                            }
                        },
                        enabled = cameraRef?.cameraInfo?.hasFlashUnit() == true,
                    )
                }
            } else {
                FlatPanel(
                    borderColor = GraphiteColors.Warning,
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                ) {
                    Text(
                        if (permanentlyDenied) {
                            "Camera permission is disabled in system settings."
                        } else {
                            "Camera access is needed to scan invite QR codes."
                        },
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 13.sp,
                    )
                    Spacer(Modifier.height(8.dp))
                    if (permanentlyDenied) {
                        SquareButton(
                            "Open App Settings",
                            onClick = {
                                val settingsIntent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                    data = Uri.fromParts("package", context.packageName, null)
                                }
                                context.startActivity(settingsIntent)
                            },
                            style = SquareButtonStyle.Accent,
                        )
                    } else {
                        SquareButton(
                            "Enable camera",
                            onClick = { requestCameraPermissionSafely() },
                            style = SquareButtonStyle.Accent,
                        )
                    }
                }
            }
            Text(statusText, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 16.dp))
            Column(modifier = Modifier.padding(16.dp)) {
                Text("Or paste the invite code text:", color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                OutlinedTextField(
                    value = manualText,
                    onValueChange = { manualText = it },
                    maxLines = 3,
                    shape = com.svaka.messenger.ui.theme.GraphiteRadii.field,
                    colors = inviteFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                SquareButton(
                    "Import invite code",
                    onClick = {
                        val b = QrPayloadCodec.decodeInvitePayload(manualText)
                        if (b != null) onQrScanned(b) else statusText = "Invalid invite code"
                    },
                    style = SquareButtonStyle.Accent,
                    icon = Icons.Filled.Description,
                )
            }
        }
    }
}

/** Pure luminance extraction with rowStride passed as dataWidth — zero Bitmap allocation per frame. */
fun decodeImageProxyQr(imageProxy: ImageProxy): String? {
    return try {
        val plane = imageProxy.planes[0]
        val buffer = plane.buffer
        val remaining = buffer.remaining()
        val bytes = ByteArray(remaining)
        buffer.get(bytes)
        QrBitmapEncoder.decodeLuminancePlaneWithStride(bytes, plane.rowStride, imageProxy.height, imageProxy.width, imageProxy.height)
    } catch (_: Exception) {
        null
    }
}

private fun hexToBytes(s: String): ByteArray? {
    if (s.length != 32) return null
    return try {
        ByteArray(16) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    } catch (_: Exception) {
        null
    }
}
