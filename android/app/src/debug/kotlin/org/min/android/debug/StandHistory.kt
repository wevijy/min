// SPDX-License-Identifier: Apache-2.0
package org.min.android.debug

import android.os.Debug
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.security.sealedContactPrefs
import org.min.android.service.mergeHistory
import org.min.android.service.previewLabels
import org.min.android.store.ContactStore
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import timber.log.Timber
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.NodeApi
import java.io.File
import kotlin.system.measureTimeMillis

/**
 * TASK-537: what a start with a long history costs in the app itself: the read
 * over the FFI, then the merge on the main thread. The rows come from a store
 * of its own under [DIR], filled by `crates/min-store/examples/history_cost.rs`
 * and sealed with that example's key; the user's chats are neither read nor
 * changed. The first run makes the account the filled file then goes into.
 */
internal object StandHistory {
    const val DIR = "stand-history"
    private const val ACCOUNT = "stand"
    private const val DEK_BYTE: Byte = 7
    private const val REPS = 3

    /** What a start reads of each chat (`NodeViewModel.HISTORY_LIMIT`). */
    private const val WINDOW = 100u
    private const val NAMES = 500

    suspend fun measure(app: MinApp) {
        val dir = File(app.filesDir, DIR).apply { mkdirs() }
        val contacts = ContactStore(sealedContactPrefs(app.prefs))
        val name = { hash: String -> contacts.displayName(hash) ?: hash.take(8) }
        NodeApi(dir.absolutePath, ByteArray(32) { DEK_BYTE }).use { api ->
            repeat(REPS) {
                lateinit var items: List<HistoryItem>
                val ffi = measureTimeMillis { items = api.history(ACCOUNT, WINDOW) }
                val chats = HashMap<String, ChatPreview>()
                val messages = HashMap<String, MutableList<ChatMsg>>()
                val merge = withContext(Dispatchers.Main) {
                    measureTimeMillis {
                        mergeHistory(items, messages, chats, emptySet(), name, app.previewLabels())
                    }
                }
                // What [NAMES] lookups cost, for a stranger and for a contact.
                val strangers = measureTimeMillis { items.take(NAMES).forEach { name(it.peerHashHex) } }
                val known = contacts.contacts().firstOrNull()
                val contact = known?.let { hash -> measureTimeMillis { repeat(NAMES) { name(hash) } } } ?: -1
                val heapMb = Runtime.getRuntime().run { totalMemory() - freeMemory() } shr 20
                Timber.i(
                    "stand: history rows=%d chats=%d ffi_ms=%d merge_ms=%d strangers500_ms=%d contact500_ms=%d heap_mb=%d pss_mb=%d",
                    items.size, chats.size, ffi, merge, strangers, contact, heapMb, Debug.getPss() shr 10,
                )
            }
        }
    }
}
