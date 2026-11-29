// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel

/**
 * TASK-633 п.9: what a person is typing in a dialog, kept across a rotation.
 * A rotation recreates the activity and every `remember` with it, so the
 * "Add node" and "Edit message" dialogs closed and lost their text. The text
 * is not put in the saved-state `Bundle`, which leaves the process in the
 * clear (TASK-553); a view model of the screen outlives the rotation without
 * it and goes with the screen. Whoever closes the dialog calls [clear].
 */
internal class KeptInput : ViewModel() {
    /** The dialog is open. */
    var open by mutableStateOf(false)

    /** The text typed so far; `null` — nothing yet, the dialog seeds its own. */
    var text by mutableStateOf<String?>(null)

    /** What the dialog is about (a message id), when it is about something. */
    var target by mutableStateOf<String?>(null)

    /** The dialog is closed: the next one starts empty. */
    fun clear() {
        open = false
        text = null
        target = null
    }
}

/** [KeptInput.text] for a field that starts empty. */
internal var KeptInput.textOrEmpty: String
    get() = text.orEmpty()
    set(value) {
        text = value
    }

/** The [KeptInput] of the dialog [key] on the current screen. */
@Composable
internal fun rememberKeptInput(key: String): KeptInput = viewModel(key = "kept-input:$key")
