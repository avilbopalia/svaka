package com.svaka.messenger.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.platform.LocalContext

/** All 17 typed route patterns from `productmap.md` §8.9. */
object NavRoutes {
    const val ONBOARDING = "onboarding"
    const val GENESIS_SETUP = "genesis_setup"
    const val UNLOCK = "unlock"
    const val CHATS = "chats"
    const val CONVERSATION_PATTERN = "conversation/{conversationIdHex}"
    const val GROUP_INFO_PATTERN = "group_info/{conversationIdHex}"
    const val INVITE_CREATE = "invite_create"
    const val INVITE_SAS = "invite_sas"
    const val INVITE_SCAN = "invite_scan"
    const val VAULT = "vault"
    const val VAULT_FOLDER_PATTERN = "vault_folder/{scope}/{folderId}"
    const val VAULT_ITEM_PATTERN = "vault_item/{fileVersionIdHex}"
    const val VIEWER_PATTERN = "viewer/{blobIdHex}"
    const val FAMILY = "family"
    const val DEVICE_DETAIL_PATTERN = "device_detail/{deviceIdHex}"
    const val SECURITY_CENTER = "security_center"
    const val SETTINGS = "settings"
    const val BACKUP = "backup"
    const val CALL_PATTERN = "call/{conversationIdHex}"

    fun conversation(idHex: String) = "conversation/$idHex"

    fun groupInfo(idHex: String) = "group_info/$idHex"

    fun call(idHex: String) = "call/$idHex"

    fun vaultFolder(scope: Int, folderId: String) = "vault_folder/$scope/$folderId"

    fun vaultItem(versionHex: String) = "vault_item/$versionHex"

    fun viewer(blobIdHex: String) = "viewer/$blobIdHex"

    fun deviceDetail(deviceIdHex: String) = "device_detail/$deviceIdHex"

    private val EXACT_SECURE = setOf(UNLOCK, INVITE_CREATE, INVITE_SAS, ONBOARDING, BACKUP, INVITE_SCAN, VAULT, CHATS, "admin_recovery")
    private val SECURE_PREFIXES = listOf("group_info/", "viewer/", "device_detail/", "call/", "conversation/", "vault_", "admin_recovery")

    /** Routes carrying QR secrets, SAS words, safety fingerprints, keys or decrypted media. */
    fun isSecureRoute(route: String?): Boolean {
        if (route == null) return false
        if (route in EXACT_SECURE) return true
        return SECURE_PREFIXES.any { route.startsWith(it) }
    }
}

tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

/**
 * `FLAG_SECURE` is enforced in every non-debug build. Debug builds (`.dev`, synthetic data
 * only) skip it so emulator screenshots / screen recordings work for UI review.
 */
val secureFlagsEnabled: Boolean = !com.svaka.messenger.BuildConfig.DEBUG

/** Applies or clears `WindowManager.LayoutParams.FLAG_SECURE` on route changes (§8.9 route guards). */
@Composable
fun SecureFlagEffect(currentRoute: String?) {
    val activity = LocalContext.current.findActivity()
    val secure = secureFlagsEnabled && NavRoutes.isSecureRoute(currentRoute)
    LaunchedEffect(currentRoute, secure) {
        activity?.window?.let { w ->
            if (secure) {
                w.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }
    DisposableEffect(Unit) {
        onDispose {
            activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
