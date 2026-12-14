// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.min.android.MainActivity
import org.min.android.R
import org.min.android.store.ContactPrefs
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
 * `LxmfReceived` that offered it (the service hears every event, Min open or
 * not). Under the lock FFI reads fail (TASK-484), so the store cannot be
 * asked at the end; TASK-539: each pending offer's sender is kept in
 * [offers] — the sealed prefs the contacts' mutes live in, readable under
 * the lock — and a file offered before the process restarted is told as any
 * other. One value under one key: the sealing decorator seals values, not
 * key names, so a key per file would list file ids in `min_prefs.xml`. A
 * file whose offer was not kept (evicted past [MAX_OFFERS], or offered
 * before this was kept) is still told without a name.
 *
 * TASK-749 (decided 2026-12-14): with Min open a finished file follows the
 * message rule (TASK-736): a file in the chat on screen says nothing, the
 * bubble shows it; a file in any other chat, or with the chat list on
 * screen, is told. A sender this process does not know is told too: whether
 * its chat is on screen cannot be said.
 *
 * TASK-749 AC#2 (emulator, 2026-12-14): a file pulled right after its
 * message raised a second notification next to "New message" from the same
 * chat. A chat the message notification still names ([toldAsMessage]) is
 * not told again: opening it shows the file. A file finished after that
 * notification served (the chat was opened, the person tapped download and
 * left) is told as before.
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
    private val offers: ContactPrefs,
    private val toldAsMessage: (String) -> Boolean = { false },
    private val nameOf: (String) -> String,
) {
    // The sender of each file an offer named, until its pull ends; the
    // oldest goes first past MAX_OFFERS (offers that never end: never tapped).
    // Read from [offers] on first use, written back on every change.
    private val senders by lazy {
        object : LinkedHashMap<String, String>() {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?) = size > MAX_OFFERS
        }.apply {
            offers.getString(KEY_OFFERS)?.split(SEP)?.forEach { pair ->
                val (file, sender) = pair.split(PAIR).takeIf { it.size == 2 } ?: return@forEach
                put(file, sender)
            }
        }
    }

    private fun keep() {
        if (senders.isEmpty()) {
            offers.remove(KEY_OFFERS)
        } else {
            offers.putString(KEY_OFFERS, senders.entries.joinToString(SEP) { (file, sender) -> "$file$PAIR$sender" })
        }
    }

    // Files told since Min was last in front, by sender; `null` = not known here.
    private val done = LinkedHashMap<String?, Int>()

    /**
     * Every event the node gives; [backgrounded] — Min is not on screen;
     * [openChat] — the chat on screen while it is
     * ([org.min.android.di.AppContainer.openChat]), `null` for none.
     */
    @Synchronized
    fun onEvent(ev: NodeEvent, backgrounded: Boolean, openChat: String? = null) {
        when (ev) {
            is NodeEvent.LxmfReceived -> ev.fileIdHex?.let {
                senders[it.lowercase()] = ev.sourceHashHex
                keep()
            }
            is NodeEvent.FileTransfer -> onTransfer(ev.fileIdHex.lowercase(), ev.status, backgrounded, openChat)
            else -> Unit
        }
    }

    private fun onTransfer(fileId: String, status: FileTransferStatus, backgrounded: Boolean, openChat: String?) {
        val ended = status == FileTransferStatus.Done || status is FileTransferStatus.Refused
        if (!ended) return
        val sender = senders.remove(fileId)?.also { keep() }
        if (status != FileTransferStatus.Done) return
        // TASK-749: in front, the chat on screen shows the file in its bubble.
        if (!backgrounded && sender != null && openChat != null && MissedSource.isChat(sender, openChat)) return
        if (sender != null && silenced(sender)) return
        // TASK-749 AC#2: one notification per message — its chat is already told.
        if (sender != null && toldAsMessage(sender)) return
        // TASK-540, decided 2026-11-01: "Nothing" means no file notice at all.
        if (level() == NotificationContent.NOTHING) return
        done[sender] = (done[sender] ?: 0) + 1
        post()
    }

    /**
     * Min is on screen: on its return ([returned]) the chats show every file
     * told; while it stays open, the chat that opens ([openChat]) shows its
     * own, and the others stay told (TASK-749).
     */
    @Synchronized
    fun clear(returned: Boolean = true, openChat: String? = null) {
        val before = done.size
        if (returned) {
            done.clear()
        } else if (openChat != null) {
            done.keys.removeAll { it != null && MissedSource.isChat(it, openChat) }
        }
        when {
            done.isEmpty() -> context.getSystemService(NotificationManager::class.java).cancel(notificationId)
            done.size != before -> post()
        }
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
        const val KEY_OFFERS = "files.offered"
        const val SEP = ","
        const val PAIR = ":"
    }
}
