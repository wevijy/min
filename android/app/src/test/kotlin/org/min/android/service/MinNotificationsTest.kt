// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-428: the service notification stays off the lock screen and out of
 * the messages' group; messages pop up.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class MinNotificationsTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val nm = app.getSystemService(NotificationManager::class.java)

    @Test
    fun the_retired_channels_are_replaced() {
        nm.createNotificationChannel(NotificationChannel("min_fg", "old", NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel("min_msgs", "old", NotificationManager.IMPORTANCE_DEFAULT))
        assertNotNull("control: the old channel is there before", nm.getNotificationChannel("min_fg"))

        MinNotifications.ensureChannels(app)

        for (id in MinNotifications.RETIRED_CHANNELS) assertNull(id, nm.getNotificationChannel(id))
        val service = nm.getNotificationChannel(MinNotifications.SERVICE_CHANNEL)
        assertEquals(NotificationManager.IMPORTANCE_LOW, service.importance)
        assertEquals(Notification.VISIBILITY_SECRET, service.lockscreenVisibility)
        val messages = nm.getNotificationChannel(MinNotifications.MESSAGES_CHANNEL)
        assertEquals("a message pops up", NotificationManager.IMPORTANCE_HIGH, messages.importance)
        assertEquals(Notification.VISIBILITY_PRIVATE, messages.lockscreenVisibility)
    }

    @Test
    fun the_service_is_secret_on_the_lock_screen() {
        val n = MinNotifications.serviceBuilder(app).setContentTitle("Min is running").build()
        assertEquals(Notification.VISIBILITY_SECRET, n.visibility)
        assertEquals(MinNotifications.SERVICE_CHANNEL, n.channelId)
    }

    @Test
    fun service_and_messages_are_never_one_group() {
        val service = MinNotifications.serviceBuilder(app).build()
        val messages = MinNotifications.messagesBuilder(app).build()
        assertNotNull("an app group, so the system does not autogroup it", service.group)
        assertNotNull(messages.group)
        assertNotEquals(service.group, messages.group)
        assertEquals(Notification.VISIBILITY_PRIVATE, messages.visibility)
        assertEquals(MinNotifications.MESSAGES_CHANNEL, messages.channelId)
    }

    /** TASK-428: the Settings row shows while a message notification would not. */
    @Test
    fun messages_blocked_reads_the_app_switch_and_the_channel() {
        MinNotifications.ensureChannels(app)
        val shadow = org.robolectric.Shadows.shadowOf(nm)
        shadow.setNotificationsEnabled(true)
        assertEquals("control: all on", false, MinNotifications.messagesBlocked(app))
        assertEquals(
            android.provider.Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS,
            MinNotifications.settingsIntent(app).action,
        )

        nm.createNotificationChannel(
            nm.getNotificationChannel(MinNotifications.MESSAGES_CHANNEL).apply { importance = NotificationManager.IMPORTANCE_NONE },
        )
        assertEquals("the messages channel is off", true, MinNotifications.messagesBlocked(app))

        shadow.setNotificationsEnabled(false)
        assertEquals("Min may not notify", true, MinNotifications.messagesBlocked(app))
        val intent = MinNotifications.settingsIntent(app)
        assertEquals(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS, intent.action)
        assertEquals(app.packageName, intent.getStringExtra(android.provider.Settings.EXTRA_APP_PACKAGE))
    }

    /**
     * TASK-831: the messages channel sounds Min's motif. A channel's sound is
     * fixed at creation, so the channel has a new id and the old one
     * (`min_messages`, TASK-428) is retired: an install that had it loses it
     * and gets the new one with the sound.
     */
    @Test
    fun messages_channel_carries_the_min_sound() {
        nm.createNotificationChannel(NotificationChannel("min_messages", "old", NotificationManager.IMPORTANCE_HIGH))
        assertNotNull("control: the old channel is there before", nm.getNotificationChannel("min_messages"))

        MinNotifications.ensureChannels(app)

        assertNull("the soundless channel is gone", nm.getNotificationChannel("min_messages"))
        val messages = nm.getNotificationChannel(MinNotifications.MESSAGES_CHANNEL)
        assertNotNull(messages)
        val sound = messages.sound
        assertNotNull("the channel has a sound", sound)
        assertEquals(android.content.ContentResolver.SCHEME_ANDROID_RESOURCE, sound!!.scheme)
        assertEquals(app.packageName, sound.authority)
        assertEquals("the sound is the motif in res/raw", org.min.android.R.raw.min_notify.toString(), sound.lastPathSegment)
        assertEquals(
            android.media.AudioAttributes.USAGE_NOTIFICATION,
            messages.audioAttributes.usage,
        )
        val bytes = app.resources.openRawResource(org.min.android.R.raw.min_notify).use { it.readBytes() }
        assertEquals("the motif file, Ogg Vorbis", "OggS", String(bytes, 0, 4, Charsets.US_ASCII))
        assertEquals("a message still pops up", NotificationManager.IMPORTANCE_HIGH, messages.importance)
    }

    /**
     * TASK-904: a message vibrates. A channel does not unless it says so, and
     * what an installed channel says is fixed, so the silent one is retired.
     */
    @Test
    fun a_message_vibrates_also_over_an_older_install() {
        nm.createNotificationChannel(
            NotificationChannel("min_messages_motif", "Messages", NotificationManager.IMPORTANCE_HIGH),
        )
        assertFalse("control: a channel is still by default", nm.getNotificationChannel("min_messages_motif").shouldVibrate())
        MinNotifications.ensureChannels(app)
        assertNull("the still channel is gone", nm.getNotificationChannel("min_messages_motif"))
        assertTrue(nm.getNotificationChannel(MinNotifications.MESSAGES_CHANNEL).shouldVibrate())
        assertFalse("control: the service stays still", nm.getNotificationChannel(MinNotifications.SERVICE_CHANNEL).shouldVibrate())
    }
}
