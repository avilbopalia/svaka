package com.svaka.messenger.calls

import android.app.Notification
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.svaka.messenger.R
import com.svaka.messenger.ipc.CallBinderStub
import com.svaka.messenger.notify.SvakaNotificationChannels

/**
 * Foreground service running in `:calls` process (§8.7). Declared `exported=false` plus signature
 * permission `com.svaka.messenger.permission.INTERNAL_IPC`. Stops itself when all call sessions end
 * so Android never couples call FGS lifetime to the main process.
 */
class CallsForegroundService : Service() {
    private lateinit var engine: WebRtcCallProcessEngine
    private lateinit var stub: CallBinderStub
    private val fgLock = Any()
    private var foregroundActive = false
    private var videoActive = false

    override fun onCreate() {
        super.onCreate()
        engine = WebRtcCallProcessEngine(applicationContext)
        stub = CallBinderStub(this, engine)
    }

    override fun onBind(intent: Intent?): IBinder = stub

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val isVideo = intent?.getBooleanExtra(EXTRA_IS_VIDEO, false) ?: false
        startCallForeground(isVideo)
        return START_STICKY
    }

    fun startCallForeground(isVideo: Boolean) {
        synchronized(fgLock) {
            SvakaNotificationChannels.ensureCreated(this)
            val n: Notification = NotificationCompat.Builder(this, SvakaNotificationChannels.CALLS_ONGOING)
                .setSmallIcon(R.drawable.ic_svaka)
                .setContentTitle("SVAKA call in progress")
                .setContentText("Ongoing family call")
                .setOngoing(true)
                .setSilent(true)
                .build()
            val type = ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE or
                (if (isVideo || videoActive) ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA else 0)
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(NOTIFICATION_ID, n, type)
                } else {
                    startForeground(NOTIFICATION_ID, n)
                }
                foregroundActive = true
                videoActive = videoActive || isVideo
            } catch (_: SecurityException) {
                // Missing microphone/camera grant: keep binder alive; UI surfaces permission state.
                foregroundActive = false
            }
        }
    }

    fun stopCallForegroundWhenIdle() {
        synchronized(fgLock) {
            if (!foregroundActive) {
                stopSelf()
                return
            }
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } else {
                    @Suppress("DEPRECATION")
                    stopForeground(true)
                }
            } catch (_: Exception) {
            }
            foregroundActive = false
            videoActive = false
            stopSelf()
        }
    }

    override fun onDestroy() {
        runCatching { engine.shutdownEverything() }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        }
        super.onDestroy()
    }

    companion object {
        const val EXTRA_IS_VIDEO = "isVideo"
        const val NOTIFICATION_ID = 7101
    }
}
