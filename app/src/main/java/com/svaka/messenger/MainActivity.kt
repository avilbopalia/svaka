package com.svaka.messenger

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.svaka.messenger.notify.SvakaNotificationFactory
import com.svaka.messenger.security.lock.AppLockState
import com.svaka.messenger.ui.AppNavHost
import com.svaka.messenger.ui.AppServices
import com.svaka.messenger.ui.NavRoutes
import com.svaka.messenger.ui.theme.GraphiteTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : FragmentActivity() {
    private var cachedAppServices: AppServices? = null
    private var pendingExternalRoute by mutableStateOf<String?>(null)
    private var pendingRequiresLockCheck by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        val appServices = resolveAppServices()
        if (savedInstanceState == null) {
            queueExternalRouteFromIntent(intent, appServices)
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                while (true) {
                    delay(AUTO_LOCK_TICK_INTERVAL_MS)
                    appServices.lockController.tick()
                }
            }
        }
        setContent {
            val settings by appServices.settingsVm().uiState.collectAsStateWithLifecycle()
            val lockState by appServices.lockController.state.collectAsStateWithLifecycle()
            val deliverableExternalRoute = if (
                canDeliverExternalRoute(
                    lockState = lockState,
                    isFamilyInitialized = appServices.isFamilyInitialized(),
                    requiresLockCheck = pendingRequiresLockCheck,
                )
            ) {
                pendingExternalRoute
            } else {
                null
            }
            GraphiteTheme(
                oledBlack = settings.oledBlack,
                amberAccent = settings.amberAccent,
            ) {
                AppNavHost(
                    services = appServices,
                    startDestination = appServices.initialRoute(),
                    externalRoute = deliverableExternalRoute,
                    onExternalRouteConsumed = {
                        pendingExternalRoute = null
                        pendingRequiresLockCheck = false
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        queueExternalRouteFromIntent(intent, resolveAppServices())
    }

    // androidx.activity 1.9.x generates 31-bit ActivityResult request codes for Compose
    // launchers, while FragmentActivity (needed for BiometricPrompt) rejects anything above
    // 0xFFFF ("Can only use lower 16 bits for requestCode"). Remap high request codes to a
    // bounded 16-bit slot before FragmentActivity sees them and translate back on result.
    private val requestCodeLock = Any()
    private val fullToMasked = HashMap<Int, Int>()
    private val maskedToFull = HashMap<Int, Int>()
    private var nextMaskedCode = 0x1000

    private fun maskRequestCode(requestCode: Int): Int {
        if ((requestCode and 0xffff0000.toInt()) == 0) return requestCode
        synchronized(requestCodeLock) {
            fullToMasked[requestCode]?.let { return it }
            while (maskedToFull.containsKey(nextMaskedCode)) {
                nextMaskedCode = if (nextMaskedCode >= 0x7ffe) 0x1000 else nextMaskedCode + 1
            }
            val masked = nextMaskedCode
            maskedToFull[masked] = requestCode
            fullToMasked[requestCode] = masked
            return masked
        }
    }

    private fun unmaskRequestCode(requestCode: Int): Int = synchronized(requestCodeLock) {
        val original = maskedToFull.remove(requestCode) ?: requestCode
        fullToMasked.remove(original)
        original
    }

    override fun startActivityForResult(intent: Intent, requestCode: Int) {
        super.startActivityForResult(intent, maskRequestCode(requestCode))
    }

    override fun startActivityForResult(intent: Intent, requestCode: Int, options: Bundle?) {
        super.startActivityForResult(intent, maskRequestCode(requestCode), options)
    }

    override fun startIntentSenderForResult(
        intent: android.content.IntentSender,
        requestCode: Int,
        fillInIntent: Intent?,
        flagsMask: Int,
        flagsValues: Int,
        extraFlags: Int,
    ) {
        super.startIntentSenderForResult(intent, maskRequestCode(requestCode), fillInIntent, flagsMask, flagsValues, extraFlags)
    }

    override fun startIntentSenderForResult(
        intent: android.content.IntentSender,
        requestCode: Int,
        fillInIntent: Intent?,
        flagsMask: Int,
        flagsValues: Int,
        extraFlags: Int,
        options: Bundle?,
    ) {
        super.startIntentSenderForResult(intent, maskRequestCode(requestCode), fillInIntent, flagsMask, flagsValues, extraFlags, options)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(unmaskRequestCode(requestCode), resultCode, data)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(unmaskRequestCode(requestCode), permissions, grantResults)
    }

    override fun onStart() {
        super.onStart()
        resolveAppServices().lockController.onAppForegrounded()
    }

    override fun onStop() {
        if (!isChangingConfigurations) {
            (cachedAppServices ?: (application as? SvakaApp)?.appServices())?.lockController?.onAppBackgrounded()
        }
        super.onStop()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        (cachedAppServices ?: (application as? SvakaApp)?.appServices())?.lockController?.onUserActivity()
    }

    private fun resolveAppServices(): AppServices {
        cachedAppServices?.let { return it }
        val resolved = (application as? SvakaApp)?.appServices() ?: AppServices.get(applicationContext)
        cachedAppServices = resolved
        return resolved
    }

    private fun queueExternalRouteFromIntent(intent: Intent?, services: AppServices) {
        services.lockController.tick()
        val parsed = parseAllowlistedRoute(intent) ?: return
        pendingRequiresLockCheck = intent?.getBooleanExtra(EXTRA_REQUIRES_LOCK_CHECK, false) == true
        pendingExternalRoute = parsed
    }

    private fun parseAllowlistedRoute(intent: Intent?): String? {
        if (intent == null) return null
        return when (intent.getStringExtra(SvakaNotificationFactory.EXTRA_ROUTE)) {
            "security_center" -> NavRoutes.SECURITY_CENTER
            "conversation" -> {
                val cidBytes = intent.getByteArrayExtra(SvakaNotificationFactory.EXTRA_CONVERSATION_ID)
                val hex = when {
                    cidBytes != null && (cidBytes.size == 16 || cidBytes.size == 32) -> {
                        cidBytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    }
                    else -> {
                        intent.getStringExtra(SvakaNotificationFactory.EXTRA_CONVERSATION_ID)
                            ?.lowercase()
                            ?.takeIf { CONVERSATION_HEX_REGEX.matches(it) }
                    }
                }
                if (hex != null) NavRoutes.conversation(hex) else NavRoutes.CHATS
            }
            else -> null
        }
    }

    private fun canDeliverExternalRoute(
        lockState: AppLockState,
        isFamilyInitialized: Boolean,
        requiresLockCheck: Boolean,
    ): Boolean {
        if (lockState == AppLockState.STARTUP_LOCKED || lockState == AppLockState.STRICT_LOCKED) return false
        if (requiresLockCheck && !isFamilyInitialized) return false
        if (!isFamilyInitialized) return false
        return true
    }

    private companion object {
        const val EXTRA_REQUIRES_LOCK_CHECK = "requiresLockCheck"
        const val AUTO_LOCK_TICK_INTERVAL_MS = 5_000L
        val CONVERSATION_HEX_REGEX = Regex("^[0-9a-f]{32}([0-9a-f]{32})?$")
    }
}
