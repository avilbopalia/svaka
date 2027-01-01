package com.svaka.messenger

import android.annotation.SuppressLint
import android.app.Application
import com.svaka.messenger.notify.SvakaNotificationChannels
import com.svaka.messenger.ui.AppServices

class SvakaApp : Application() {
    @Volatile
    private var appServices: AppServices? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
        SvakaNotificationChannels.ensureCreated(this)
        servicesOverride?.let { appServices = it }
    }

    fun appServices(): AppServices = appServices ?: synchronized(this) {
        val existing = appServices
        if (existing != null) {
            existing
        } else {
            val created = servicesOverride ?: AppServices.get(applicationContext)
            appServices = created
            created
        }
    }

    fun replaceServicesForTesting(services: AppServices?) {
        servicesOverride = services
        appServices = services
    }

    companion object {
        @Volatile
        var instance: SvakaApp? = null
            private set

        /** Test-only hook injected before MainActivity launches; null in production (holds applicationContext only). */
        @SuppressLint("StaticFieldLeak")
        @Volatile
        var servicesOverride: AppServices? = null
    }
}
