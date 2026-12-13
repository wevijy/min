// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.os.Build
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.receiveAsFlow

/**
 * TASK-719 (design audit №7, decision 2026-12-13): the one way the
 * app tells the result of an action — copied, saved, failed — a Min
 * snackbar at the bottom, shown by [ErrorNoticeHost] over every screen. No
 * system toast. An error in what was typed is said under its field instead
 * ([FieldError]); an action that can be undone offers "Undo" in its own
 * screen's snackbar ([UndoableDelete]).
 *
 * [say] may be called from any thread and from code without a composition
 * (a service, a click handler with only a `Context`); a notice said while no
 * screen is shown waits in the buffer for the next one.
 */
object MinNotices {
    private val channel = Channel<String>(Channel.BUFFERED)

    /** The notices in the order they were said; collected by [ErrorNoticeHost]. */
    val notices: Flow<String> = channel.receiveAsFlow()

    /** Shows [text] as a short snackbar. */
    fun say(text: String) {
        channel.trySend(text)
    }

    /**
     * TASK-724 (decision 2026-12-13): confirms a copy exactly once.
     * From Android 13 the system shows its own clipboard preview, and a
     * snackbar on top would be a second confirmation that the preview also
     * covers — so Min says nothing there; before Android 13 the system is
     * silent and Min says [text]. Every copy site confirms through here.
     */
    fun copied(text: String) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) say(text)
    }

    /** The oldest notice not yet shown, or `null`: for tests, which run with no host. */
    internal fun takeForTest(): String? = channel.tryReceive().getOrNull()
}
