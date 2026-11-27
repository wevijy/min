// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.draft

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import timber.log.Timber
import uniffi.min_ffi.ChatDraft
import uniffi.min_ffi.DraftChatKind

/**
 * TASK-553: where the drafts of chats are kept. The app keeps them in the
 * store (`min_store::drafts`, inside the SQLCipher file, text sealed); a test
 * passes its own through [LocalDraftStore].
 *
 * Why not `rememberSaveable`: the saved-state `Bundle` leaves the process for
 * `system_server` in the clear, and a draft is user text. Why not memory: a
 * draft must survive the app lock and the death of the process.
 */
interface DraftStore {
    /** The saved draft of [chat], or null. */
    suspend fun load(kind: DraftChatKind, chat: String): ChatDraft?

    /** Save [draft] for [chat]; an empty text with no reply deletes it. */
    suspend fun save(kind: DraftChatKind, chat: String, draft: ChatDraft)
}

/**
 * TASK-572: the text of each 1:1 chat's draft, by peer address (lower-case
 * hex), for the chat list's "Draft: …" line. [refresh] reads them all from
 * the store; every save through [FfiDraftStore] keeps the map in step, so a
 * chat left with a draft shows it as the list comes back.
 *
 * Security review of `85b852d5`: the map is user text in memory, so it
 * belongs to one identity and goes with it — [clear] on logout, restore and
 * its rollback (`MinApp.resetNode`) and behind the app lock, as the voice
 * does; a save for another identity starts a fresh map; a failed read leaves
 * none.
 */
object DirectDrafts {
    private val _texts = MutableStateFlow<Map<String, String>>(emptyMap())
    @Volatile private var owner: String? = null

    /** The drafts with text; a chat with none is absent. */
    val texts: StateFlow<Map<String, String>> = _texts.asStateFlow()

    /** [identity]'s draft of [chat] is now [text] (blank: none). */
    fun put(identity: String, chat: String, text: String) {
        val key = chat.lowercase()
        synchronized(this) {
            if (owner != identity) {
                owner = identity
                _texts.value = emptyMap()
            }
            _texts.update { if (text.isBlank()) it - key else it + (key to text) }
        }
    }

    /** Forget every draft text held in memory. */
    fun clear() {
        synchronized(this) {
            owner = null
            _texts.value = emptyMap()
        }
    }

    /** Read every 1:1 draft of the active identity again. */
    suspend fun refresh(app: MinApp) {
        val identity = app.activeIdentity
        val all = identity?.let {
            withContext(Dispatchers.IO) {
                runCatching { app.nodeRepository.draftTexts(it, DraftChatKind.DIRECT) }
                    .onFailure { e -> Timber.w(e, "drafts list failed") }
                    .getOrNull()
            }
        }
        synchronized(this) {
            owner = identity.takeIf { all != null }
            _texts.value = all.orEmpty()
                .filter { it.text.isNotBlank() }
                .associate { it.chatHex.lowercase() to it.text }
        }
    }
}

/** The app's [DraftStore]: the store of the active identity, through FFI. */
class FfiDraftStore(private val app: MinApp) : DraftStore {
    override suspend fun load(kind: DraftChatKind, chat: String): ChatDraft? = withContext(Dispatchers.IO) {
        val identity = app.activeIdentity ?: return@withContext null
        runCatching { app.nodeRepository.draftGet(identity, kind, chat) }
            .onFailure { Timber.w(it, "draft load failed") }
            .getOrNull()
    }

    override suspend fun save(kind: DraftChatKind, chat: String, draft: ChatDraft) {
        withContext(Dispatchers.IO) {
            val identity = app.activeIdentity ?: return@withContext
            runCatching { app.nodeRepository.draftSet(identity, kind, chat, draft.text, draft.reply) }
                .onSuccess { if (kind == DraftChatKind.DIRECT) DirectDrafts.put(identity, chat, draft.text) }
                .onFailure { Timber.w(it, "draft save failed") }
        }
    }
}

/** The [DraftStore] screens use; null means the app's [FfiDraftStore]. */
val LocalDraftStore = staticCompositionLocalOf<DraftStore?> { null }

/** How a screen's reply is written into a draft and read back. */
interface ReplyCodec<R> {
    /** The stored form of [reply]. */
    fun encode(reply: R): String

    /** [stored] back as a reply; null when it no longer reads. */
    fun decode(stored: String): R?
}

/** The draft of one chat: the field's text and the reply it answers. */
@Stable
class DraftState<R> internal constructor() {
    /** What is typed in the field. */
    var text by mutableStateOf("")

    /** The message being answered, if the screen has replies. */
    var reply by mutableStateOf<R?>(null)

    /** True once the saved draft was read; nothing is saved before that. */
    internal var loaded by mutableStateOf(false)
}

/**
 * Writes outlive the screen: a draft is flushed as its screen leaves, and the
 * screen's own scope is cancelled by then.
 */
private val flushScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

/** Typing pauses this long before the draft is written. */
private const val SAVE_DEBOUNCE_MS = 400L

/**
 * The draft of [chat], read from the [DraftStore] once and written back while
 * the user types, when the app stops (before the app lock locks the store)
 * and when the screen leaves. A saved draft never overwrites what the user
 * already typed in the moment before it was read.
 */
@OptIn(FlowPreview::class)
@Composable
fun <R> rememberDraft(kind: DraftChatKind, chat: String, codec: ReplyCodec<R>?): DraftState<R> {
    val local = LocalDraftStore.current
    val context = LocalContext.current
    val store = remember(local, context) { local ?: FfiDraftStore(MinApp.from(context)) }
    val state = remember(kind, chat) { DraftState<R>() }
    val currentCodec by rememberUpdatedState(codec)
    // The last draft known to be in the store, so a flush writes only a change.
    val saved = remember(kind, chat) { arrayOfNulls<ChatDraft>(1) }

    fun snapshot() = ChatDraft(state.text, state.reply?.let { r -> currentCodec?.encode(r) })

    fun flush() {
        if (!state.loaded) return
        val now = snapshot()
        if (now == (saved[0] ?: EMPTY)) return
        saved[0] = now
        flushScope.launch { store.save(kind, chat, now) }
    }

    LaunchedEffect(state) {
        val stored = store.load(kind, chat)
        saved[0] = stored
        if (stored != null && state.text.isEmpty() && state.reply == null) {
            state.text = stored.text
            state.reply = stored.reply?.let { r -> currentCodec?.decode(r) }
        }
        state.loaded = true
        snapshotFlow { snapshot() }
            .drop(1)
            .debounce(SAVE_DEBOUNCE_MS)
            .collect { draft ->
                if (draft != (saved[0] ?: EMPTY)) {
                    saved[0] = draft
                    store.save(kind, chat, draft)
                }
            }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { flush() }
    DisposableEffect(state) { onDispose { flush() } }
    return state
}

private val EMPTY = ChatDraft("", null)
