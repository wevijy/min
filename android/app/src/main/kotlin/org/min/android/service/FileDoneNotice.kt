// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.min.android.MainActivity
import org.min.android.R
import uniffi.min_ffi.FileTransferStatus
import uniffi.min_ffi.NodeEvent

/**
 * TASK-527: a file the node pulled whole while Min was in the background —
 * TASK-484: under the lock too — tells the person so; the node announced it
 * (`FileTransfer{Done}`) and nothing listened until Min was opened.
 *
 * What it says follows the missed-messages notification (TASK-428): the
 * sender's name only at a level that shows names and with the app lock off,
 * and never the file's name or what it holds — "File downloaded", as the
 * "name and text" level labels a file message "File". A muted or blocked
 * contact's file says nothing, as its messages do, and at the "Nothing"
 * level no file is told at all (TASK-540).
 *
 * `FileTransfer` names only the file, so the sender comes from the
 * `LxmfReceived` that offered it, seen by this process (the service hears
 * every event, Min open or not). A file offered in an earlier life of the
 * process has no sender here and is told without a name.
 *
 * `@Synchronized`: events come from the event loop, [clear] from the
 * binder collector.
 */
internal class FileDoneNotice(
    private val context: Context,
    private val notificationId: Int,
    private val level: () -> NotificationContent,
    private val lockOn: () -> Boolean,
    private val silenced: (String) -> Boolean,
    private val nameOf: (String) -> String,
) {
    // The sender of each file an offer named, until its pull ends; the
    // oldest goes first past MAX_OFFERS (offers that never end: never tapped).
    private val senders = object : LinkedHashMap<String, String>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?) = size > MAX_OFFERS
    }

    // Files told since Min was last in front, by sender; `null` = not known here.
    private val done = LinkedHashMap<String?, Int>()

    /** Every event the node gives; [backgrounded] — Min is not on screen. */
    @Synchronized
    fun onEvent(ev: NodeEvent, backgrounded: Boolean) {
        when (ev) {
            is NodeEvent.LxmfReceived -> ev.fileIdHex?.let { senders[it.lowercase()] = ev.sourceHashHex }
            is NodeEvent.FileTransfer -> onTransfer(ev.fileIdHex.lowercase(), ev.status, backgrounded)
            else -> Unit
        }
    }

    private fun onTransfer(fileId: String, status: FileTransferStatus, backgrounded: Boolean) {
        val ended = status == FileTransferStatus.Done || status is FileTransferStatus.Refused
        if (!ended) return
        val sender = senders.remove(fileId)
        // In front, the chat's bubble shows the file.
        if (status != FileTransferStatus.Done || !backgrounded) return
        if (sender != null && silenced(sender)) return
        // TASK-540, decided 2026-11-01: "Nothing" means no file notice at all.
        if (level() == NotificationContent.NOTHING) return
        done[sender] = (done[sender] ?: 0) + 1
        post()
    }

    /** Min came to the front: the chats show the files now. */
    @Synchronized
    fun clear() {
        done.clear()
        context.getSystemService(NotificationManager::class.java).cancel(notificationId)
    }

    private fun post() {
        val total = done.values.sum()
        val sole = done.keys.singleOrNull()
        val showsNames = !lockOn() && level() != NotificationContent.NOTHING
        val title = if (showsNames && sole != null) nameOf(sole) else context.getString(R.string.app_name)
        val text = if (total == 1) {
            context.getString(R.string.notif_file_done)
        } else {
            context.getString(R.string.notif_files_done, total)
        }
        // As the missed-messages notification: one direct chat deep-links
        // into it (the hash alone; the lock gate asks first), else Min opens.
        val open = Intent(context, MainActivity::class.java).addFlags(
            Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
        )
        if (sole != null) open.putExtra(MinService.EXTRA_OPEN_CHAT_HASH, sole)
        val tap = PendingIntent.getActivity(
            context,
            notificationId,
            open,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notice = MinNotifications.messagesBuilder(context)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(tap)
            .build()
        context.getSystemService(NotificationManager::class.java).notify(notificationId, notice)
    }

    private companion object {
        const val MAX_OFFERS = 256
    }
}
