package com.svaka.messenger.sync

import android.app.Service
import android.content.Intent
import android.os.IBinder
import com.svaka.messenger.ipc.SyncNetBinderStub

/** Transient `:syncnet` service — never opens DB; main process owns envelope dedup and commits. */
class SyncNetProcessService : Service() {
    private lateinit var engine: WebRtcSyncNetEngine
    private lateinit var stub: SyncNetBinderStub

    override fun onCreate() {
        super.onCreate()
        engine = WebRtcSyncNetEngine(applicationContext)
        stub = SyncNetBinderStub(this, engine)
    }

    override fun onBind(intent: Intent?): IBinder = stub

    override fun onDestroy() {
        runCatching { engine.shutdownAll() }
        super.onDestroy()
    }
}
