package com.svaka.messenger

import android.app.Application

class SvakaApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Security-sensitive initialisation is performed lazily by AppGraph after lock state is known.
    }
}
