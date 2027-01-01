package com.svaka.messenger.ui.screens

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.svaka.messenger.calls.CallState
import com.svaka.messenger.ui.components.FlatPanel
import com.svaka.messenger.ui.components.GraphiteTopBar
import com.svaka.messenger.ui.components.SquareButton
import com.svaka.messenger.ui.components.SquareButtonStyle
import com.svaka.messenger.ui.theme.GraphiteColors
import com.svaka.messenger.ui.viewmodel.CallViewModel

/**
 * Minimal call surface (FF-19): pick a family device, or accept/decline an incoming call,
 * then mute/camera/hangup. Media path is the isolated `:calls` WebRTC engine; this screen
 * never touches audio/video frames itself.
 */
@Composable
fun CallScreen(vm: CallViewModel, onBack: () -> Unit) {
    val state by vm.uiState.collectAsState()
    val context = LocalContext.current
    var pendingStart by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    var permissionError by remember { mutableStateOf<String?>(null) }

    fun hasPermission(perm: String) =
        ContextCompat.checkSelfPermission(context, perm) == android.content.pm.PackageManager.PERMISSION_GRANTED

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
        val pending = pendingStart
        pendingStart = null
        if (pending != null && results.values.all { it }) {
            vm.startCall(pending.first, pending.second)
        } else {
            permissionError = "Microphone/camera permission denied — calls unavailable"
        }
    }

    fun beginStart(peerHex: String, isVideo: Boolean) {
        val needed = if (isVideo) {
            listOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA)
        } else {
            listOf(Manifest.permission.RECORD_AUDIO)
        }
        if (needed.all { hasPermission(it) }) {
            vm.startCall(peerHex, isVideo)
        } else {
            pendingStart = peerHex to isVideo
            permissionLauncher.launch(needed.filter { !hasPermission(it) }.toTypedArray())
        }
    }

    LaunchedEffect(Unit) { vm.refreshPeers() }

    val statusText = when (state.callState) {
        CallState.IDLE -> "No call in progress"
        CallState.INCOMING_OFFER_RECEIVED -> "Incoming call…"
        CallState.RINGING_OUT -> "Calling…"
        CallState.CONNECTING -> "Connecting…"
        CallState.ACTIVE -> "Call active (end-to-end encrypted)"
        CallState.ON_HOLD -> "On hold"
        CallState.RECONNECTING -> "Reconnecting…"
        CallState.ENDED -> "Call ended"
        CallState.MISSED -> "Missed call"
    }

    Column(modifier = Modifier.fillMaxSize().background(GraphiteColors.Bg)) {
        GraphiteTopBar("Encrypted call", onBack = onBack)
        Column(modifier = Modifier.padding(16.dp)) {
            Text(statusText, color = GraphiteColors.TextPrimary, fontSize = 16.sp)
            permissionError?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = GraphiteColors.Warning, fontSize = 13.sp)
            }
            state.error?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = GraphiteColors.TextSecondary, fontSize = 12.sp)
            }
            Spacer(Modifier.height(16.dp))
            when {
                state.notConfigured -> FlatPanel(modifier = Modifier.fillMaxWidth()) {
                    Text("Calls are not configured on this profile yet.", color = GraphiteColors.TextPrimary, fontSize = 13.sp)
                }

                state.callState == CallState.INCOMING_OFFER_RECEIVED -> {
                    Row(horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(12.dp)) {
                        SquareButton("Answer", onClick = { vm.accept() }, style = SquareButtonStyle.Accent, modifier = Modifier.weight(1f))
                        SquareButton("Decline", onClick = { vm.decline() }, style = SquareButtonStyle.Destructive, modifier = Modifier.weight(1f))
                    }
                }

                state.callState.isActiveUi -> {
                    Row(horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(12.dp)) {
                        SquareButton(
                            if (state.muted) "Unmute" else "Mute",
                            onClick = { vm.toggleMute() },
                            modifier = Modifier.weight(1f),
                        )
                        SquareButton(
                            if (state.cameraOn) "Camera off" else "Camera on",
                            onClick = { vm.toggleCamera() },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    SquareButton("Hang up", onClick = { vm.hangup() }, style = SquareButtonStyle.Destructive, modifier = Modifier.fillMaxWidth())
                }

                else -> {
                    if (state.peers.isEmpty()) {
                        Text("No other family devices are enrolled yet.", color = GraphiteColors.TextSecondary, fontSize = 13.sp)
                    } else {
                        Text("Call a family device:", color = GraphiteColors.TextSecondary, fontSize = 13.sp)
                        Spacer(Modifier.height(8.dp))
                        state.peers.forEach { peer ->
                            FlatPanel(modifier = Modifier.fillMaxWidth()) {
                                Text(peer.label, color = GraphiteColors.TextPrimary, fontSize = 13.sp)
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(12.dp)) {
                                    SquareButton("Voice call", onClick = { beginStart(peer.deviceIdHex, false) }, style = SquareButtonStyle.Accent, modifier = Modifier.weight(1f))
                                    SquareButton("Video call", onClick = { beginStart(peer.deviceIdHex, true) }, modifier = Modifier.weight(1f))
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
