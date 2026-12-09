// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.min.android.MainActivity
import org.min.android.R

/**
 * TASK-428 (decision 2026-10-20): how much a missed-messages
 * notification says, chosen in "Notifications". Default [NOTHING].
 * TASK-674 (decision 2): never the text of a message — "Name and text"
 * promised a text that 1:1 chats in the background never had, and is gone.
 */
enum class NotificationContent {
    /** "New message" — neither who nor what. */
    NOTHING,

    /** The chat's name over "New message". */
    NAME,
    ;

    companion object {
        /** The name "Name and text" was stored under before TASK-674. */
        private const val RETIRED_NAME_AND_TEXT = "NAME_AND_TEXT"

        /**
         * The level a stored name stands for. The retired "Name and text"
         * keeps the name it showed; an unknown one reads as the default.
         */
        fun fromStored(stored: String?): NotificationContent = when (stored) {
            RETIRED_NAME_AND_TEXT -> NAME
            else -> entries.firstOrNull { it.name == stored } ?: NOTHING
        }
    }
}

/** One chat of the missed-messages notification: whose, and how many. */
data class MissedChat(val key: String, val count: Int)

/** The texts of the missed-messages notification; [lines] go into an `InboxStyle`. */
data class MissedText(val title: String, val text: String, val lines: List<String>)

/** TASK-428: the missed-messages notification's texts at a [NotificationContent] level. */
object MissedNotificationText {

    /**
     * [appLockEnabled] forces [NotificationContent.NOTHING]: behind the app
     * lock the shade must not say who wrote. [nameOf] is called only at a
     * level that shows names. No level shows what was written (TASK-674).
     */
    fun render(
        context: Context,
        level: NotificationContent,
        appLockEnabled: Boolean,
        chats: List<MissedChat>,
        nameOf: (String) -> String,
    ): MissedText {
        val total = chats.sumOf { it.count }
        val app = context.getString(R.string.app_name)
        val effective = if (appLockEnabled) NotificationContent.NOTHING else level
        if (effective == NotificationContent.NOTHING) return MissedText(app, newMessages(context, total), emptyList())
        val sole = chats.singleOrNull()
        if (sole != null) return MissedText(nameOf(sole.key), newMessages(context, sole.count), emptyList())
        val lines = chats.map { chat -> context.getString(R.string.msgs_notif_line, nameOf(chat.key), chat.count) }
        return MissedText(app, newMessages(context, total), lines)
    }

    private fun newMessages(context: Context, count: Int): String =
        if (count == 1) {
            context.getString(R.string.notif_new_message)
        } else {
            context.getString(R.string.notif_new_messages, count)
        }
}

/**
 * TASK-531: the missed-messages notification a dead process left behind.
 * Android keeps a posted notification when the process dies, but the
 * [MissedTracker] that could take a message's text out of it
 * ([MissedTracker.forget]) dies with the process. A message that expired
 * (its `MessageExpired` was lost with the process, or arrived to a fresh
 * tracker that never counted it) or was erased meanwhile kept its text in
 * the shade until Min was opened.
 *
 * Nothing says which of its messages are still there: the tracker kept no
 * record outside memory, and the notification's own extras are readable by
 * notification listeners, so they carry no chat keys. So the start keeps
 * only the signal — "New messages", with neither who nor what nor how many —
 * and rewrites it without a second alert.
 */
internal object MissedOrphan {
    fun clearOnStart(context: Context, notificationId: Int) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.activeNotifications.none { it.id == notificationId }) return
        val open = Intent(context, MainActivity::class.java).addFlags(
            Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
        )
        val tap = PendingIntent.getActivity(
            context,
            0,
            open,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notice = MinNotifications.messagesBuilder(context)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.notif_missed_unknown))
            .setContentIntent(tap)
            .setOnlyAlertOnce(true)
            .build()
        manager.notify(notificationId, notice)
    }
}
