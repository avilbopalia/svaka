package com.svaka.messenger.notify

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.MainActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SvakaNotificationsTest {
    @Test
    fun five_spec_channels_created_with_exact_ids_and_importance() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        SvakaNotificationChannels.ensureCreated(context)
        val nm = context.getSystemService(NotificationManager::class.java)
        val channels = nm.notificationChannels.map { it.id }.toSet()
        for (expected in listOf(
            "messages_default", "calls_incoming", "calls_ongoing", "security_alerts", "storage_backup",
        )) assertTrue("channel $expected missing", expected in channels)

        assertEquals(NotificationManager.IMPORTANCE_HIGH, nm.getNotificationChannel("calls_incoming").importance)
        assertEquals(NotificationManager.IMPORTANCE_LOW, nm.getNotificationChannel("calls_ongoing").importance)
        assertEquals(NotificationManager.IMPORTANCE_HIGH, nm.getNotificationChannel("security_alerts").importance)
        assertEquals(NotificationManager.IMPORTANCE_LOW, nm.getNotificationChannel("storage_backup").importance)
        assertEquals(Notification.VISIBILITY_PRIVATE, nm.getNotificationChannel("messages_default").lockscreenVisibility)
    }

    @Test
    fun notification_privacy_levels_hide_content_from_body_style_and_pending_intent() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        val notice = LocalMessageNotice(
            conversationId = ByteArray(16) { 3 }, msgId = ByteArray(16) { 4 },
            senderDisplayName = "Mum", text = "Super secret kidney recipe", isGroup = false,
        )
        val full = SvakaNotificationFactory.buildMessageNotification(context, notice, NotificationPrivacyLevel.FULL_PREVIEW)
        assertEquals("Mum", full.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString())
        assertEquals("Super secret kidney recipe", full.extras.getCharSequence(Notification.EXTRA_TEXT)?.toString())
        assertTrue(full.extras.containsKey(Notification.EXTRA_MESSAGES))

        val senderOnly = SvakaNotificationFactory.buildMessageNotification(context, notice, NotificationPrivacyLevel.SENDER_ONLY)
        assertEquals("Sent you a message", senderOnly.extras.getCharSequence(Notification.EXTRA_TEXT)?.toString())
        assertFalse(senderOnly.extras.getCharSequence(Notification.EXTRA_TEXT).toString().contains("kidney"))

        val generic = SvakaNotificationFactory.buildMessageNotification(context, notice, NotificationPrivacyLevel.GENERIC_ONLY)
        assertEquals("New activity in SVAKA", generic.extras.getCharSequence(Notification.EXTRA_TEXT)?.toString())
        assertEquals(Notification.VISIBILITY_SECRET, generic.visibility)
        assertFalse(generic.extras.containsKey(Notification.EXTRA_MESSAGES))

        // PendingIntent immutable and carries only opaque IDs, never message text.
        val pi = generic.contentIntent!!
        assertTrue(shadowOf(pi).flags and PendingIntent.FLAG_IMMUTABLE != 0)
        val savedIntent = shadowOf(pi).savedIntent
        assertEquals(LockGateTrampolineActivity::class.java.name, savedIntent.component?.className)
        assertFalse(savedIntent.hasExtra("text"))
        for (key in savedIntent.extras?.keySet() ?: emptySet()) {
            val v = savedIntent.extras?.get(key)
            if (v is String) {
                assertFalse(v.contains("kidney"))
                assertFalse(v.contains("Mum"))
            }
        }
    }

    @Test
    fun trampoline_forwards_only_route_extras_to_main_activity_and_finishes() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        val start = Intent(context, LockGateTrampolineActivity::class.java).apply {
            putExtra(SvakaNotificationFactory.EXTRA_ROUTE, "conversation")
            putExtra(SvakaNotificationFactory.EXTRA_CONVERSATION_ID, ByteArray(16) { 9 })
            putExtra("text", "must not leak")
        }
        val controller = Robolectric.buildActivity(LockGateTrampolineActivity::class.java, start).setup()
        val activity = controller.get()
        assertTrue(activity.isFinishing)
        val next = shadowOf(context).nextStartedActivity
        assertNotNull(next)
        assertEquals(MainActivity::class.java.name, next.component?.className)
        assertEquals(true, next.getBooleanExtra("requiresLockCheck", false))
        assertFalse(next.hasExtra("text"))
        assertEquals(16, next.getByteArrayExtra(SvakaNotificationFactory.EXTRA_CONVERSATION_ID)?.size)
        controller.close()
    }
}
