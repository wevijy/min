// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.min.android.MainActivity
import org.min.android.R
import uniffi.min_ffi.NodeEvent

/**
 * TASK-428 (decision 2026-10-20): how much a missed-messages
 * notification says, chosen in "Privacy". Default [NOTHING].
 */
enum class NotificationContent {
    /** "New message" — neither who nor what. */
    NOTHING,

    /** The chat's name over "New message". */
    NAME,

    /** The chat's name and its last message ("Photo", "Voice message" for media). */
    NAME_AND_TEXT,
}

/** What the last missed message of a chat was, for [NotificationContent.NAME_AND_TEXT]. */
sealed interface MissedPreview {
    data class Text(val text: String) : MissedPreview
    data object Voice : MissedPreview
    data object Photo : MissedPreview
    data object File : MissedPreview

    companion object {
        /** A preview never holds more of a message than this many characters. */
        const val MAX_CHARS = 120

        /**
         * The preview an event carries, or `null` when it carries no content:
         * a message spooled while the store was locked
         * ([NodeEvent.BackgroundMessageSpooled]) is not read for a
         * notification — it reaches the chat when Min is opened.
         */
        fun of(event: NodeEvent): MissedPreview? = when (event) {
            is NodeEvent.LxmfReceived -> when {
                event.voice -> Voice
                event.image != null -> Photo
                event.files.isNotEmpty() || event.fileIdHex != null -> File
                else -> text(event.content)
            }
            is NodeEvent.GroupMessageReceived -> text(event.plaintext.toString(Charsets.UTF_8))
            is NodeEvent.ChannelPostReceived -> text(event.content)
            else -> null
        }

        private fun text(raw: String): Text? =
            raw.trim().takeIf { it.isNotEmpty() }?.let { Text(it.take(MAX_CHARS)) }
    }
}

/** One chat of the missed-messages notification. */
data class MissedChat(val key: String, val count: Int, val preview: MissedPreview?)

/** The texts of the missed-messages notification; [lines] go into an `InboxStyle`. */
data class MissedText(val title: String, val text: String, val lines: List<String>)

/** TASK-428: the missed-messages notification's texts at a [NotificationContent] level. */
object MissedNotificationText {

    /**
     * [appLockEnabled] forces [NotificationContent.NOTHING]: behind the app
     * lock the shade must not say who wrote. [nameOf] is called only at a
     * level that shows names.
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
        val withText = effective == NotificationContent.NAME_AND_TEXT
        val sole = chats.singleOrNull()
        if (sole != null) {
            val preview = sole.preview?.takeIf { withText }
            val text = preview?.let { label(context, it) } ?: newMessages(context, sole.count)
            return MissedText(nameOf(sole.key), text, emptyList())
        }
        val lines = chats.map { chat ->
            val name = nameOf(chat.key)
            val preview = chat.preview?.takeIf { withText }
            if (preview != null) {
                context.getString(R.string.notif_line_text, name, label(context, preview))
            } else {
                context.getString(R.string.msgs_notif_line, name, chat.count)
            }
        }
        return MissedText(app, newMessages(context, total), lines)
    }

    private fun newMessages(context: Context, count: Int): String =
        if (count == 1) {
            context.getString(R.string.notif_new_message)
        } else {
            context.getString(R.string.notif_new_messages, count)
        }

    private fun label(context: Context, preview: MissedPreview): String = when (preview) {
        is MissedPreview.Text -> preview.text
        MissedPreview.Voice -> context.getString(R.string.notif_preview_voice)
        MissedPreview.Photo -> context.getString(R.string.notif_preview_photo)
        MissedPreview.File -> context.getString(R.string.notif_preview_file)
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
