package com.svaka.messenger.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.svaka.messenger.calls.CallState
import com.svaka.messenger.ui.components.FlatPanel
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.findActivity
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.viewmodel.CallViewModel

private sealed interface PendingCallRequest {
    data class Single(val peerHex: String, val isVideo: Boolean) : PendingCallRequest

    data class Mesh(val peerHexes: List<String>, val isVideo: Boolean) : PendingCallRequest

    val isVideoRequest: Boolean
        get() = when (this) {
            is Single -> isVideo
            is Mesh -> isVideo
        }
}

/**
 * Minimal call surface (FF-19): pick a family device, or accept/decline an incoming call,
 * then mute/camera/hangup. Media path is the isolated `:calls` WebRTC engine; this screen
 * never touches audio/video frames itself.
 */
@Composable
fun CallScreen(vm: CallViewModel, onBack: () -> Unit) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val activity = remember(context) { context.findActivity() }
    var pendingRequest by remember { mutableStateOf<PendingCallRequest?>(null) }
    var rationalePermissions by remember { mutableStateOf<List<String>?>(null) }
    var permanentlyDenied by remember { mutableStateOf(false) }
    var askedNotificationsOnce by remember { mutableStateOf(false) }
    var permissionError by remember { mutableStateOf<String?>(null) }

    fun hasPermission(perm: String): Boolean =
        ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED

    fun mandatoryPermissions(isVideo: Boolean): List<String> =
        if (isVideo) {
            listOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA)
        } else {
            listOf(Manifest.permission.RECORD_AUDIO)
        }

    fun allDesiredPermissions(isVideo: Boolean): List<String> = buildList {
        addAll(mandatoryPermissions(isVideo))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !askedNotificationsOnce) {
            add(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    fun dispatchCall(req: PendingCallRequest) {
        when (req) {
            is PendingCallRequest.Single -> vm.startCall(req.peerHex, req.isVideo)
            is PendingCallRequest.Mesh -> vm.startMeshCall(req.peerHexes, req.isVideo)
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { _ ->
        val pending = pendingRequest
        pendingRequest = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            askedNotificationsOnce = true
        }
        val mandatory = mandatoryPermissions(pending?.isVideoRequest == true)
        val mandatoryGranted = mandatory.all { hasPermission(it) }
        if (mandatoryGranted && pending != null) {
            permanentlyDenied = false
            permissionError = if (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                !hasPermission(Manifest.permission.POST_NOTIFICATIONS)
            ) {
                "Call notifications disabled — enable in Settings to see ongoing call controls in notification shade"
            } else {
                null
            }
            dispatchCall(pending)
        } else if (!mandatoryGranted) {
            val missingMandatory = mandatory.filter { !hasPermission(it) }
            val anyNeedsRationale = activity != null && missingMandatory.any {
                ActivityCompat.shouldShowRequestPermissionRationale(activity, it)
            }
            permanentlyDenied = !anyNeedsRationale
            permissionError = if (permanentlyDenied) {
                "Microphone/camera permission permanently denied — open App Settings to grant access"
            } else {
                "Microphone/camera permission denied — calls require these permissions"
            }
        }
    }

    fun requestPermissionsAndStart(req: PendingCallRequest) {
        val mandatoryMissing = mandatoryPermissions(req.isVideoRequest).filter { !hasPermission(it) }
        val desiredMissing = allDesiredPermissions(req.isVideoRequest).filter { !hasPermission(it) }
        if (mandatoryMissing.isEmpty() && desiredMissing.isEmpty()) {
            permissionError = null
            permanentlyDenied = false
            dispatchCall(req)
            return
        }
        pendingRequest = req
        val showRationale = activity != null && desiredMissing.any {
            ActivityCompat.shouldShowRequestPermissionRationale(activity, it)
        }
        if (showRationale) {
            rationalePermissions = desiredMissing
        } else {
            permissionLauncher.launch(desiredMissing.toTypedArray())
        }
    }

    // Re-evaluate permission warning when returning from system App Settings.
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && hasPermission(Manifest.permission.RECORD_AUDIO)) {
                permanentlyDenied = false
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || hasPermission(Manifest.permission.POST_NOTIFICATIONS)) {
                    permissionError = null
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val currentRationale = rationalePermissions
    if (currentRationale != null) {
        val permNames = currentRationale.joinToString(", ") { perm ->
            when (perm) {
                Manifest.permission.RECORD_AUDIO -> "Microphone"
                Manifest.permission.CAMERA -> "Camera"
                Manifest.permission.POST_NOTIFICATIONS -> "Notifications"
                else -> perm
            }
        }
        AlertDialog(
            onDismissRequest = {
                rationalePermissions = null
                pendingRequest = null
            },
            title = { Text("Permissions needed for calls") },
            text = {
                Text("SVAKA uses $permNames only during encrypted calls (and ongoing call notifications). Nothing is sent to third-party servers.")
            },
            confirmButton = {
                SquareButton(
                    "Continue",
                    onClick = {
                        val toRequest = currentRationale
                        rationalePermissions = null
                        permissionLauncher.launch(toRequest.toTypedArray())
                    },
                    style = SquareButtonStyle.Accent,
                )
            },
            dismissButton = {
                SquareButton(
                    "Cancel",
                    onClick = {
                        rationalePermissions = null
                        pendingRequest = null
                    },
                )
            },
        )
    }

    LaunchedEffect(Unit) { vm.refreshPeers() }

    val statusText = when (state.callState) {
        CallState.IDLE -> "No call in progress"
        CallState.INCOMING_OFFER_RECEIVED -> "Incoming call…"
        CallState.RINGING_OUT -> "Calling…"
        CallState.CONNECTING -> "Connecting…"
        CallState.ACTIVE -> "Call active (end-to-end encrypted)" + if (state.quality.isNotBlank()) " — quality: ${state.quality}" else ""
        CallState.ON_HOLD -> "On hold"
        CallState.RECONNECTING -> "Reconnecting…"
        CallState.ENDED -> "Call ended"
        CallState.MISSED -> "Missed call"
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = { GraphiteTopBar("Encrypted call", onBack = onBack) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        ) {
            Text(statusText, color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp)
            permissionError?.let {
                Spacer(Modifier.height(8.dp))
                FlatPanel(borderColor = GraphiteColors.Warning, modifier = Modifier.fillMaxWidth()) {
                    Text(it, color = GraphiteColors.Warning, fontSize = 13.sp)
                    if (permanentlyDenied) {
                        Spacer(Modifier.height(8.dp))
                        SquareButton(
                            "Open App Settings",
                            onClick = {
                                val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                    data = Uri.fromParts("package", context.packageName, null)
                                }
                                context.startActivity(intent)
                            },
                            style = SquareButtonStyle.Accent,
                        )
                    }
                }
            }
            state.error?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            }
            Spacer(Modifier.height(16.dp))
            when {
                state.notConfigured -> FlatPanel(modifier = Modifier.fillMaxWidth()) {
                    Text("Calls are not configured on this profile yet.", color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                }

                state.callState == CallState.INCOMING_OFFER_RECEIVED -> {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        SquareButton("Answer", onClick = { vm.accept() }, style = SquareButtonStyle.Accent, modifier = Modifier.weight(1f))
                        SquareButton("Decline", onClick = { vm.decline() }, style = SquareButtonStyle.Destructive, modifier = Modifier.weight(1f))
                    }
                }

                state.callState.isActiveUi -> {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        SquareButton(
                            if (state.muted) "Unmute" else "Mute",
                            onClick = { vm.toggleMute() },
                            modifier = Modifier.weight(1f),
                        )
                        SquareButton(
                            if (state.held) "Resume" else "Hold",
                            onClick = { vm.toggleHold() },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        SquareButton(
                            "Route: ${state.audioRoute.name.lowercase()}",
                            onClick = { vm.cycleAudioRoute() },
                            modifier = Modifier.weight(1f),
                        )
                        SquareButton(
                            if (state.cameraOn) "Camera off" else "Camera on",
                            onClick = { vm.toggleCamera() },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        SquareButton("Audio only", onClick = { vm.switchToAudioOnly() }, modifier = Modifier.weight(1f))
                        SquareButton("Switch cam", onClick = { vm.switchCamera() }, modifier = Modifier.weight(1f))
                        SquareButton("Restart ICE", onClick = { vm.restartIce() }, modifier = Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(12.dp))
                    SquareButton("Hang up", onClick = { vm.hangup() }, style = SquareButtonStyle.Destructive, modifier = Modifier.fillMaxWidth())
                }

                else -> {
                    if (state.peers.isEmpty()) {
                        Text("No other family devices are enrolled yet.", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
                    } else {
                        Text("Call a family device:", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
                        Spacer(Modifier.height(8.dp))
                        state.peers.forEach { peer ->
                            FlatPanel(modifier = Modifier.fillMaxWidth()) {
                                Text(peer.label, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                    SquareButton(
                                        "Voice call",
                                        onClick = { requestPermissionsAndStart(PendingCallRequest.Single(peer.deviceIdHex, false)) },
                                        style = SquareButtonStyle.Accent,
                                        modifier = Modifier.weight(1f),
                                    )
                                    SquareButton(
                                        "Video call",
                                        onClick = { requestPermissionsAndStart(PendingCallRequest.Single(peer.deviceIdHex, true)) },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }
                            Spacer(Modifier.height(10.dp))
                        }
                        if (state.peers.size >= 2) {
                            val allPeerHexes = state.peers.map { it.deviceIdHex }
                            val maxVoice = minOf(allPeerHexes.size, 5) // 6 total incl. host
                            val maxVideo = minOf(allPeerHexes.size, 3) // 4 total incl. host
                            FlatPanel(modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    "Group (mesh) call — up to 4 video / 6 audio devices",
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontSize = 12.sp,
                                )
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                    SquareButton(
                                        "Mesh voice (${maxVoice + 1})",
                                        onClick = {
                                            requestPermissionsAndStart(PendingCallRequest.Mesh(allPeerHexes.take(maxVoice), false))
                                        },
                                        modifier = Modifier.weight(1f),
                                    )
                                    SquareButton(
                                        "Mesh video (${maxVideo + 1})",
                                        onClick = {
                                            requestPermissionsAndStart(PendingCallRequest.Mesh(allPeerHexes.take(maxVideo), true))
                                        },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }
                            Spacer(Modifier.height(10.dp))
                        }
                    }
                }
            }
        }
    }
}
