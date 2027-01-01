package com.svaka.messenger.notify

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.Person
import com.svaka.messenger.MainActivity
import com.svaka.messenger.R
import java.security.MessageDigest

enum class NotificationPrivacyLevel(val wire: Int) {
    FULL_PREVIEW(1),
    SENDER_ONLY(2),
    GENERIC_ONLY(3),
    ;

    companion object {
        fun fromWire(value: Int): NotificationPrivacyLevel = entries.firstOrNull { it.wire == value } ?: GENERIC_ONLY
    }
}

data class LocalMessageNotice(
    val conversationId: ByteArray,
    val msgId: ByteArray,
    val senderDisplayName: String,
    val text: String,
    val isGroup: Boolean,
)

object SvakaNotificationChannels {
    const val MESSAGES_DEFAULT = "messages_default"
    const val CALLS_INCOMING = "calls_incoming"
    const val CALLS_ONGOING = "calls_ongoing"
    const val SECURITY_ALERTS = "security_alerts"
    const val STORAGE_BACKUP = "storage_backup"

    fun ensureCreated(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        val channels = listOf(
            NotificationChannel(MESSAGES_DEFAULT, "Messages", NotificationManager.IMPORTANCE_DEFAULT).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                description = "New family and direct chat messages"
            },
            NotificationChannel(CALLS_INCOMING, "Incoming calls", NotificationManager.IMPORTANCE_HIGH).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                description = "Incoming family calls"
            },
            NotificationChannel(CALLS_ONGOING, "Ongoing calls", NotificationManager.IMPORTANCE_LOW).apply {
                setSound(null, null)
                enableVibration(false)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
                description = "Active call in progress"
            },
            NotificationChannel(SECURITY_ALERTS, "Security & key alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                description = "Key changes, device revocations and recovery events"
            },
            NotificationChannel(STORAGE_BACKUP, "Vault & storage", NotificationManager.IMPORTANCE_LOW).apply {
                setSound(null, null)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
                description = "Backup reminders and storage notices"
            },
        )
        for (c in channels) nm.createNotificationChannel(c)
    }
}

/**
 * Builds notifications ONLY from locally decrypted `messages` rows (never from push payload
 * bytes, §8.9). Every `PendingIntent` uses `FLAG_IMMUTABLE or FLAG_UPDATE_CURRENT` and targets
 * the non-exported lock-checking trampoline activity.
 */
object SvakaNotificationFactory {
    const val EXTRA_ROUTE = "svaka.route"
    const val EXTRA_CONVERSATION_ID = "svaka.conversationId"
    const val EXTRA_ALERT_KIND = "svaka.alertKind"
    const val ROUTE_LOCK_GATE = "lock_gate"
    const val GENERIC_TEXT = "New activity in SVAKA"

    fun buildMessageNotification(
        context: Context,
        notice: LocalMessageNotice,
        privacy: NotificationPrivacyLevel,
        lockScreenSecret: Boolean = false,
        muted: Boolean = false,
    ): Notification {
        require(notice.conversationId.size == 16 && notice.msgId.size == 16) { "bad notice ids" }
        val title: String
        val body: String
        when (privacy) {
            NotificationPrivacyLevel.FULL_PREVIEW -> {
                title = notice.senderDisplayName.ifBlank { "Family" }
                body = notice.text.take(400)
            }
            NotificationPrivacyLevel.SENDER_ONLY -> {
                title = notice.senderDisplayName.ifBlank { "Family" }
                body = "Sent you a message"
            }
            NotificationPrivacyLevel.GENERIC_ONLY -> {
                title = "SVAKA"
                body = GENERIC_TEXT
            }
        }
        val intent = Intent(context, LockGateTrampolineActivity::class.java).apply {
            action = "com.svaka.messenger.action.OPEN_ROUTE"
            setPackage(context.packageName)
            putExtra(EXTRA_ROUTE, "conversation")
            putExtra(EXTRA_CONVERSATION_ID, notice.conversationId.copyOf())
            // Message text/sender never placed in PendingIntent extras (survive lock screen / logs).
            putExtra("nonce", notificationRequestCode(notice.msgId))
        }
        val pi = PendingIntent.getActivity(
            context, notificationRequestCode(notice.msgId), intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = NotificationCompat.Builder(context, SvakaNotificationChannels.MESSAGES_DEFAULT)
            .setSmallIcon(R.drawable.ic_svaka)
            .setContentTitle(title)
            .setContentText(body)
            .setVisibility(
                if (lockScreenSecret || privacy == NotificationPrivacyLevel.GENERIC_ONLY) {
                    NotificationCompat.VISIBILITY_SECRET
                } else {
                    NotificationCompat.VISIBILITY_PRIVATE
                },
            )
            .setAutoCancel(true)
            .setSilent(muted)
            .setContentIntent(pi)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)

        if (privacy != NotificationPrivacyLevel.GENERIC_ONLY) {
            val style = androidx.core.app.NotificationCompat.MessagingStyle(Person.Builder().setName("You").build())
            style.addMessage(body, System.currentTimeMillis(), Person.Builder().setName(title).build())
            builder.setStyle(style)
        }
        return builder.build()
    }

    /** Generic lock-screen-safe security alert (key change, revocation, recovery succession). */
    fun buildSecurityAlertNotification(context: Context, unacknowledgedCount: Int, alertKind: String): Notification {
        val intent = Intent(context, LockGateTrampolineActivity::class.java).apply {
            action = "com.svaka.messenger.action.OPEN_ROUTE"
            setPackage(context.packageName)
            putExtra(EXTRA_ROUTE, "security_center")
            putExtra(EXTRA_ALERT_KIND, alertKind)
        }
        val pi = PendingIntent.getActivity(
            context, SECURITY_ALERT_REQUEST_CODE, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val text = if (unacknowledgedCount > 1) "$unacknowledgedCount security alerts need review" else "Security event needs review"
        return NotificationCompat.Builder(context, SvakaNotificationChannels.SECURITY_ALERTS)
            .setSmallIcon(R.drawable.ic_svaka)
            .setContentTitle("SVAKA security")
            .setContentText(text)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
    }

    fun notificationRequestCode(msgId: ByteArray): Int {
        val d = MessageDigest.getInstance("SHA-256").digest(msgId)
        return java.nio.ByteBuffer.wrap(d, 0, 4).int and 0x7fffffff
    }

    const val SECURITY_ALERT_REQUEST_CODE = 90001
}

/**
 * Non-exported internal trampoline checking app lock state before navigating (§8.9).
 * Never forwards decrypted content through intent extras.
 */
class LockGateTrampolineActivity : android.app.Activity() {
    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        super.onCreate(savedInstanceState)
        val forward = Intent(this, MainActivity::class.java).apply {
            action = "com.svaka.messenger.action.OPEN_ROUTE"
            flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            intent.getStringExtra(SvakaNotificationFactory.EXTRA_ROUTE)?.let {
                putExtra(SvakaNotificationFactory.EXTRA_ROUTE, it)
            }
            intent.getByteArrayExtra(SvakaNotificationFactory.EXTRA_CONVERSATION_ID)?.let {
                putExtra(SvakaNotificationFactory.EXTRA_CONVERSATION_ID, it)
            }
            intent.getStringExtra(SvakaNotificationFactory.EXTRA_ALERT_KIND)?.let {
                putExtra(SvakaNotificationFactory.EXTRA_ALERT_KIND, it)
            }
            // Never forward Extra_NONCE body; lock state always checked by MainActivity on route open.
            putExtra("requiresLockCheck", true)
        }
        startActivity(forward)
        finish()
    }
}
