// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.net.Uri
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import org.min.android.R
import timber.log.Timber

/**
 * TASK-428: Min's two notification channels and how each kind of
 * notification is set apart.
 *
 * Field round 2026-10-20: "no notification about a new message", and the
 * lock screen showed a Min "message" that was the service. On the emulator
 * (API 35) the missed-messages notification was posted, but Android
 * autogrouped it with the ongoing service notification into one "Min" card
 * (`ranker_group`, its summary ongoing and on the messages channel), and at
 * `IMPORTANCE_DEFAULT` it never popped up. So:
 * - each kind carries its own group key, so the system has nothing to
 *   autogroup;
 * - messages pop up (`IMPORTANCE_HIGH`, as other messengers do);
 * - the service is never on the lock screen (`VISIBILITY_SECRET`, on the
 *   channel and on the notification).
 *
 * A channel's importance and lock-screen visibility cannot be changed
 * once created, so both channels have new ids and the old ones are deleted.
 */
internal object MinNotifications {
    const val SERVICE_CHANNEL = "min_service"
    /**
     * TASK-831: a channel's sound is fixed when it is created, so the channel
     * with Min's motif has a new id; `min_messages` (TASK-428, no sound of
     * its own) is retired. A person's own settings of the old channel (muted,
     * say) do not carry over. TASK-904: vibration is fixed the same way, so
     * the channel that vibrates has a new id too.
     */
    const val MESSAGES_CHANNEL = "min_messages_motif_vibrate"

    /** The ids before TASK-428, TASK-831 and TASK-904; deleted on every start. */
    val RETIRED_CHANNELS = listOf("min_fg", "min_msgs", "min_messages", "min_messages_motif")

    const val SERVICE_GROUP = "org.min.android.SERVICE"
    const val MESSAGES_GROUP = "org.min.android.MESSAGES"

    /** Create the channels (idempotent) and drop the retired ones. */
    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(
                SERVICE_CHANNEL,
                context.getString(R.string.svc_channel),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                lockscreenVisibility = NotificationCompat.VISIBILITY_SECRET
                setShowBadge(false)
            },
        )
        nm.createNotificationChannel(
            NotificationChannel(
                MESSAGES_CHANNEL,
                context.getString(R.string.msgs_channel),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
                enableVibration(true)
                // TASK-831: the final motif of the promo, A4 → E5 → A5 (`res/raw/min_notify.ogg`).
                // USAGE_NOTIFICATION: the COMMUNICATION_* usages are deprecated since
                // API 33, and the builder turns them into this one anyway.
                setSound(
                    Uri.parse("${ContentResolver.SCHEME_ANDROID_RESOURCE}://${context.packageName}/${R.raw.min_notify}"),
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build(),
                )
            },
        )
        for (id in RETIRED_CHANNELS) {
            // Refused while a foreground notification still sits on it; the
            // next start deletes it.
            runCatching { nm.deleteNotificationChannel(id) }
                .onFailure { Timber.w(it, "retired channel %s not deleted", id) }
        }
    }

    /**
     * TASK-428: a missed-messages notification would not show — Min may not
     * post notifications at all (on Android 13+ also: `POST_NOTIFICATIONS`
     * not granted), or the user turned the messages channel off.
     */
    fun messagesBlocked(context: Context): Boolean {
        val nm = NotificationManagerCompat.from(context)
        if (!nm.areNotificationsEnabled()) return true
        val channel = nm.getNotificationChannel(MESSAGES_CHANNEL) ?: return false
        return channel.importance == NotificationManager.IMPORTANCE_NONE
    }

    /**
     * TASK-428: the system screen that turns them back on: the messages
     * channel when only it is off, Min's notification settings otherwise.
     */
    fun settingsIntent(context: Context): Intent {
        val appEnabled = NotificationManagerCompat.from(context).areNotificationsEnabled()
        val intent = if (appEnabled) {
            Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_CHANNEL_ID, MESSAGES_CHANNEL)
        } else {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
        }
        return intent.putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
    }

    /** The ongoing service notification, before its texts and action. */
    fun serviceBuilder(context: Context): NotificationCompat.Builder =
        NotificationCompat.Builder(context, SERVICE_CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setGroup(SERVICE_GROUP)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)

    /** The missed-messages notification, before its texts and tap. */
    fun messagesBuilder(context: Context): NotificationCompat.Builder =
        NotificationCompat.Builder(context, MESSAGES_CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setGroup(MESSAGES_GROUP)
            // MSGR-NOTIFY N2: when the user hides sensitive content on the
            // lock screen, only "Min" shows there, without who or how many.
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
}
