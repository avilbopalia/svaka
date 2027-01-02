package com.svaka.messenger.push

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.WorkManager
import com.svaka.messenger.SvakaApp
import com.svaka.messenger.ui.AppServices
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.MessagingReceiver
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage
import org.unifiedpush.android.connector.keys.KeyManager

/**
 * UnifiedPush connector receiver (connector 3.3.0). Holds only process-safe callbacks set by
 * the application container (`AppGraph`); all network push effects are bounded and idempotent.
 */
class SvakaPushService : MessagingReceiver() {
    override fun getKeyManager(context: Context): KeyManager =
        SvakaPushKeyManager(KeystorePushKeyStore(context))

    override fun onMessage(context: Context, message: PushMessage, instance: String) {
        if (!instance.matches(Regex("^[A-Za-z0-9_.-]{1,64}$"))) return
        if (PushRuntimeHooks.intakeProvider == null) {
            (context.applicationContext as? SvakaApp)?.appServices()
                ?: AppServices.get(context.applicationContext)
        }
        val intake = PushRuntimeHooks.intakeProvider?.invoke(context)
        val result = intake?.handlePush(instance, message.content, message.decrypted)
        PushRuntimeHooks.diagnosticCounter?.invoke(result)
        when (result) {
            is PushWakeResult.SyncWake -> enqueueMlsSync(context)
            is PushWakeResult.CallRingWake -> PushRuntimeHooks.callRingHandler?.invoke(result)
            is PushWakeResult.Staged -> Unit
            is PushWakeResult.Dropped -> Unit
            null -> Unit
        }
    }

    override fun onNewEndpoint(context: Context, endpoint: PushEndpoint, instance: String) {
        if (!instance.matches(Regex("^[A-Za-z0-9_.-]{1,64}$"))) return
        val store = KeystorePushKeyStore(context)
        if (store.load(instance) == null) return
        store.updateEndpoint(instance, endpoint.url)
        PushRuntimeHooks.endpointChangedHandler?.invoke(context, instance, endpoint.url, endpoint.temporary)
        enqueueMlsSync(context)
    }

    override fun onRegistrationFailed(context: Context, reason: FailedReason, instance: String) {
        // Never crash receiver on distributor failure; record diagnostics via hook and sync opportunistically.
        PushRuntimeHooks.registrationFailedHandler?.invoke(context, reason, instance)
    }

    override fun onUnregistered(context: Context, instance: String) {
        if (!instance.matches(Regex("^[A-Za-z0-9_.-]{1,64}$"))) return
        val store = KeystorePushKeyStore(context)
        if (store.load(instance) == null) return
        store.delete(instance)
        PushRuntimeHooks.endpointChangedHandler?.invoke(context, instance, null, false)
    }

    companion object {
        const val INSTANCE_MAIN = "main"
        const val UNIQUE_SYNC_WORK = "svaka.push.mls-sync"

        fun enqueueMlsSync(context: Context) {
            val req = androidx.work.OneTimeWorkRequest.Builder(SvakaPushSyncWorker::class.java)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(context.applicationContext)
                .enqueueUniqueWork(UNIQUE_SYNC_WORK, ExistingWorkPolicy.REPLACE, req)
        }

        /** Registers with saved/selected distributor using instance "main". */
        fun registerWithDistributor(context: Context) {
            UnifiedPush.register(context, INSTANCE_MAIN)
        }

        fun unregisterFromDistributor(context: Context) {
            UnifiedPush.unregister(context, INSTANCE_MAIN)
        }

        fun availableDistributors(context: Context): List<String> = UnifiedPush.getDistributors(context)
    }
}

/** Hooks injected by application composition root (keeps BroadcastReceiver stateless & testable). */
object PushRuntimeHooks {
    var intakeProvider: ((Context) -> PushIntakeCoordinator?)? = null
    var diagnosticCounter: ((PushWakeResult?) -> Unit)? = null
    var callRingHandler: ((PushWakeResult.CallRingWake) -> Unit)? = null
    var endpointChangedHandler: ((Context, String, String?, Boolean) -> Unit)? = null
    var registrationFailedHandler: ((Context, FailedReason, String) -> Unit)? = null
    var syncRunner: (() -> Boolean)? = null
    var suspendSyncRunner: (suspend () -> Boolean)? = null
}

/** Background sync worker enqueued by push wakeups (network-constrained unique work). */
class SvakaPushSyncWorker(context: Context, params: androidx.work.WorkerParameters) :
    CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val suspendRunner = PushRuntimeHooks.suspendSyncRunner
        if (suspendRunner != null) {
            return try {
                if (suspendRunner.invoke()) Result.success() else Result.retry()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                Result.retry()
            }
        }
        val runner = PushRuntimeHooks.syncRunner
            ?: return Result.success() // nothing configured (e.g. locked/cold test process)
        return try {
            if (runner.invoke()) Result.success() else Result.retry()
        } catch (_: Exception) {
            Result.retry()
        }
    }
}
