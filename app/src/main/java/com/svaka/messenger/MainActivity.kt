package com.svaka.messenger

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import com.svaka.messenger.notify.SvakaNotificationFactory
import com.svaka.messenger.ui.AppNavHost
import com.svaka.messenger.ui.AppServices
import com.svaka.messenger.ui.NavRoutes
import com.svaka.messenger.ui.theme.GraphiteTheme

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val appServices = (application as? SvakaApp)?.appServices() ?: AppServices.get(applicationContext)
        setContent {
            GraphiteTheme(
                oledBlack = false,
                amberAccent = false,
            ) {
                AppNavHost(
                    services = appServices,
                    startDestination = initialRouteFromIntent(services = appServices),
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val appServices = (application as? SvakaApp)?.appServices()
        appServices?.lockController?.onAppForegrounded()
    }

    override fun onStop() {
        val appServices = (application as? SvakaApp)?.appServices()
        if (!isChangingConfigurations) appServices?.lockController?.onAppBackgrounded()
        super.onStop()
    }

    private fun initialRouteFromIntent(services: AppServices): String {
        val base = services.initialRoute()
        if (base == NavRoutes.UNLOCK || base == NavRoutes.ONBOARDING) return base
        return when (intent?.getStringExtra(SvakaNotificationFactory.EXTRA_ROUTE)) {
            "security_center" -> NavRoutes.SECURITY_CENTER
            "conversation" -> {
                val cid = intent?.getByteArrayExtra(SvakaNotificationFactory.EXTRA_CONVERSATION_ID)
                if (cid != null && cid.size == 16) {
                    NavRoutes.conversation(cid.joinToString("") { "%02x".format(it.toInt() and 0xff) })
                } else {
                    NavRoutes.CHATS
                }
            }
            else -> base
        }
    }
}
