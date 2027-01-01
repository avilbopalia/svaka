package com.svaka.messenger.ui.screens

import android.Manifest
import android.graphics.Bitmap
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
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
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
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.InviteState
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.ui.components.FlatPanel
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.components.StatusChip
import com.svaka.messenger.ui.components.StatusLevel
import com.svaka.messenger.ui.qr.QrBitmapEncoder
import com.svaka.messenger.ui.qr.QrPayloadCodec
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.viewmodel.InviteViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

@Composable
private fun inviteFieldColors() = TextFieldDefaults.colors()

@Composable
fun InviteCreateScreen(
    vm: InviteViewModel,
    onRequestBiometric: (String, (Boolean) -> Unit) -> Unit,
    onShowSas: () -> Unit,
    onBack: () -> Unit,
) {
    val state by vm.uiState.collectAsState()
    DisposableEffect(Unit) {
        onDispose { /* leaving screen without consuming handled by cancel button / timer */ }
    }

    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Invite to family", onBack = {
            vm.cancelAndBurn()
            onBack()
        })
        Column(modifier = Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
            if (!state.inviteReady) {
                Text("1. Choose invite type", color = GraphiteColors.TextPrimary, fontSize = 16.sp)
                Spacer(Modifier.height(8.dp))
                SquareButton(
                    "New member (a person joining family)",
                    onClick = { vm.chooseMode(InviteMode.NEW_MEMBER, null) },
                    style = if (state.mode == InviteMode.NEW_MEMBER) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Text("Additional device for an existing member requires entering their 16-byte member ID (hex):", color = GraphiteColors.TextSecondary, fontSize = 12.sp)
                var memberHex by remember { mutableStateOf("") }
                OutlinedTextField(
                    value = memberHex, onValueChange = { memberHex = it.take(32) },
                    label = { Text("Target memberId hex (32 chars)") },
                    singleLine = true, colors = inviteFieldColors(), modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                SquareButton(
                    "Add device for existing member",
                    onClick = {
                        val bytes = hexToBytes(memberHex)
                        vm.chooseMode(InviteMode.ADD_DEVICE_FOR_MEMBER, bytes)
                    },
                    style = if (state.mode == InviteMode.ADD_DEVICE_FOR_MEMBER) SquareButtonStyle.Accent else SquareButtonStyle.Plain,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (state.mode == InviteMode.NEW_MEMBER) {
                    Spacer(Modifier.height(12.dp))
                    Text("Role (joiner cannot self-select; signed into QR):", color = GraphiteColors.TextSecondary, fontSize = 13.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SquareButton("Member", onClick = { vm.selectRole(MemberRole.MEMBER) }, style = if (state.role == MemberRole.MEMBER) SquareButtonStyle.Accent else SquareButtonStyle.Plain)
                        SquareButton("Co-admin", onClick = { vm.selectRole(MemberRole.CO_ADMIN) }, style = if (state.role == MemberRole.CO_ADMIN) SquareButtonStyle.Accent else SquareButtonStyle.Plain)
                    }
                }
                Spacer(Modifier.height(20.dp))
                SquareButton(
                    text = if (state.busy) "Generating…" else "Confirm with biometrics & show QR",
                    onClick = { onRequestBiometric("Confirm to show invite QR") { ok -> vm.issueInviteAfterBiometric(ok) } },
                    enabled = !state.busy, style = SquareButtonStyle.Accent, modifier = Modifier.fillMaxWidth(),
                )
            } else {
                StatusChip("SINGLE USE · ACTIVE", StatusLevel.VERIFIED)
                Spacer(Modifier.height(12.dp))
                Box(
                    modifier = Modifier.fillMaxWidth().background(Color.White).padding(20.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    val qrText = state.qrContent ?: ""
                    val bitmap by produceState<Bitmap?>(initialValue = null, qrText) {
                        value = withContext(Dispatchers.Default) { QrBitmapEncoder.render(qrText, sizePx = 560) }
                    }
                    val bmp = bitmap
                    if (bmp != null) {
                        Image(bitmap = bmp.asImageBitmap(), contentDescription = "Single-use invite QR code", modifier = Modifier.aspectRatio(1f).fillMaxWidth())
                    } else {
                        Text("Rendering QR…", color = Color.Black)
                    }
                }
                Spacer(Modifier.height(12.dp))
                // Isolated countdown composable: recomposition per second never touches QR Image above.
                InviteCountdownLabel(vm, modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(12.dp))
                Text("Joiner scans this QR on their phone. Then compare the six numbered SAS words together — never approve over chat screenshot alone.", color = GraphiteColors.TextSecondary, fontSize = 13.sp)
                Spacer(Modifier.height(12.dp))
                SquareButton("Open SAS comparison screen", onClick = onShowSas, style = SquareButtonStyle.Accent, modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(8.dp))
                SquareButton("Burn invite & close QR", onClick = { vm.cancelAndBurn() }, style = SquareButtonStyle.Destructive, modifier = Modifier.fillMaxWidth())
            }
            state.notice?.let {
                Spacer(Modifier.height(12.dp))
                Text(it, color = if (state.nonceState == InviteState.CONSUMED) GraphiteColors.Verified else GraphiteColors.Warning)
            }
        }
    }
}

/** Owns its local 1s tick state so parent QR composable never recomposes on timer ticks. */
@Composable
private fun InviteCountdownLabel(vm: InviteViewModel, modifier: Modifier = Modifier) {
    var secondsLeft by remember { mutableStateOf(300L) }
    LaunchedEffect(Unit) {
        while (secondsLeft > 0L) {
            delay(1_000L)
            secondsLeft = (secondsLeft - 1).coerceAtLeast(0L)
            if (secondsLeft == 0L) vm.tickMonotonic(System.currentTimeMillis() / 1000L + 10_000L)
        }
    }
    Text("Expires in $secondsLeft s (monotonic timer — 5 min max)", color = GraphiteColors.Warning, fontFamily = FontFamily.Monospace, modifier = modifier)
}

@Composable
fun InviteSasScreen(
    vm: InviteViewModel,
    onFinished: () -> Unit,
    onConfirmMatch: (() -> Unit)? = null,
    onCancelOrMismatch: (() -> Unit)? = null,
    bridgeStatusText: String = "",
) {
    val state by vm.uiState.collectAsState()
    var showBurnConfirm by remember { mutableStateOf(false) }
    val isActive = state.nonceState == InviteState.ACTIVE || state.nonceState == null

    // Prevents accidental Back from silently abandoning an active SAS without burning nonce.
    androidx.activity.compose.BackHandler(enabled = isActive) {
        showBurnConfirm = true
    }

    if (showBurnConfirm) {
        AlertDialog(
            onDismissRequest = { showBurnConfirm = false },
            title = { Text("Cancel SAS verification?") },
            text = { Text("Leaving or mismatching burns this invite immediately. No roster entry is written. Ask admin for a new QR next time.") },
            confirmButton = {
                SquareButton("Cancel & burn nonce", onClick = {
                    showBurnConfirm = false
                    (onCancelOrMismatch ?: vm::confirmSasMismatchOrBack).invoke()
                }, style = SquareButtonStyle.Destructive)
            },
            dismissButton = {
                SquareButton("Keep comparing", onClick = { showBurnConfirm = false })
            },
        )
    }

    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg).padding(16.dp).verticalScroll(rememberScrollState())) {
        GraphiteTopBar("Verify 6 SAS words", onBack = { if (isActive) showBurnConfirm = true else onFinished() })
        Spacer(Modifier.height(12.dp))
        StatusChip(
            "STATE: ${state.nonceState?.name ?: "NOT STARTED"}",
            when (state.nonceState) {
                InviteState.CONSUMED -> StatusLevel.VERIFIED
                InviteState.BURNED, InviteState.EXPIRED -> StatusLevel.DANGER
                else -> StatusLevel.WARNING
            }
        )
        Spacer(Modifier.height(16.dp))
        if (bridgeStatusText.isNotEmpty()) {
            Text(bridgeStatusText, color = GraphiteColors.TextSecondary, fontSize = 12.sp)
            Spacer(Modifier.height(6.dp))
        }
        Text("Both phones must show these exact words and numbers in the same order:", color = GraphiteColors.TextPrimary)
        Spacer(Modifier.height(12.dp))
        FlatPanel(borderColor = GraphiteColors.InteractiveBorder) {
            if (state.sasWords.isEmpty()) {
                Text("Words appear once both peers exchange the authenticated handshake transcript.", color = GraphiteColors.TextSecondary)
            } else {
                state.sasWords.forEachIndexed { i, word ->
                    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                        Text("%02d".format(i + 1), color = GraphiteColors.Accent, fontFamily = FontFamily.Monospace, fontSize = 18.sp)
                        Text("  $word", color = GraphiteColors.TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 20.sp)
                    }
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        if (isActive) {
            SquareButton(
                "Codes match — commit enrollment",
                onClick = { (onConfirmMatch ?: vm::confirmSasMatch).invoke() },
                enabled = state.sasWords.size == 6,
                style = SquareButtonStyle.Accent,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            SquareButton(
                "Codes mismatch / cancel (burn nonce)",
                onClick = { (onCancelOrMismatch ?: vm::confirmSasMismatchOrBack).invoke() },
                style = SquareButtonStyle.Destructive,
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

@Composable
fun InviteScanScreen(
    onQrScanned: (ByteArray) -> Unit,
    onCancel: () -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var hasPermission by remember { mutableStateOf(false) }
    var cameraRef by remember { mutableStateOf<Camera?>(null) }
    var torchOn by remember { mutableStateOf(false) }
    var manualText by remember { mutableStateOf("") }
    var statusText by remember { mutableStateOf("Point camera at the admin's QR code") }
    val lastDecodeMs = remember { longArrayOf(0L) }

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        hasPermission = granted
        if (!granted) statusText = "Camera permission denied — use manual paste below or grant in system settings"
    }

    LaunchedEffect(Unit) {
        permissionLauncher.launch(Manifest.permission.CAMERA)
    }

    // Torch must turn OFF when leaving scanner/unbinding camera (FF-02).
    DisposableEffect(Unit) {
        onDispose {
            runCatching { cameraRef?.cameraControl?.enableTorch(false) }
            torchOn = false
        }
    }

    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Scan invite QR", onBack = {
            cameraRef?.let { c -> c.cameraControl.enableTorch(false) }
            torchOn = false
            onCancel()
        })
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
                            } catch (e: Exception) {
                                statusText = "Camera unavailable on this device — use manual paste below"
                            }
                        }, ContextCompat.getMainExecutor(ctx))
                        previewView
                    },
                )
            }
            Row(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                SquareButton(
                    text = if (torchOn) "Torch OFF" else "Torch ON",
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
        }
        Text(statusText, color = GraphiteColors.TextSecondary, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 16.dp))
        Column(modifier = Modifier.padding(16.dp)) {
            Text("Manual / offline payload fallback (SVAKAQ1:… string):", color = GraphiteColors.TextPrimary, fontSize = 13.sp)
            OutlinedTextField(
                value = manualText, onValueChange = { manualText = it }, maxLines = 3,
                colors = inviteFieldColors(), modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            SquareButton(
                "Import QR payload",
                onClick = {
                    val b = QrPayloadCodec.decodeInvitePayload(manualText)
                    if (b != null) onQrScanned(b) else statusText = "Invalid SVAKAQ1: payload string"
                },
                style = SquareButtonStyle.Accent,
            )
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
