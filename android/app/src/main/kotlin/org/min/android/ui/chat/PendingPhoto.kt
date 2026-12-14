// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.net.Uri
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.media.ImageAttachment

/**
 * TASK-727: the picked photo in the send preview, and the choices made
 * there, kept across a recreated activity (a rotation, the theme, the
 * language). In a plain `remember` they were lost with it: the preview
 * vanished and the chat showed empty.
 *
 * A view model of the chat screen, as `KeptInput` (TASK-633): it outlives
 * the recreation and goes with the screen. Not the saved-state `Bundle`:
 * the picture is megabytes over its limit, and what is put there leaves the
 * process in the clear (`PlaintextUiStatePolicyTest`). Not the `Uri` read
 * again: that would decode and shrink a camera photo once more on every
 * rotation, and the picker's grant is not promised past the process.
 */
internal class PendingPhoto : ViewModel() {
    /** What was picked: the file's own bytes, the shrunk version, where it came from. */
    class Picked(val original: ByteArray, val encoded: ImageAttachment.Encoded, val uri: Uri)

    /** The photo in the preview; `null` — the preview is closed. */
    var picked by mutableStateOf<Picked?>(null)
        private set

    /** The original is chosen (TASK-691: behind a long press on Send). */
    var originalChosen by mutableStateOf(false)

    /** TASK-715: the original leaves without its metadata. */
    var cleanOriginal by mutableStateOf(false)

    /** Open the preview for a new pick, its choices reset. */
    fun show(picked: Picked) {
        this.picked = picked
        originalChosen = false
        cleanOriginal = false
    }

    /** The preview is closed: sent or dismissed. */
    fun clear() {
        picked = null
        originalChosen = false
        cleanOriginal = false
    }
}

/** The [PendingPhoto] of the chat [key] (one per chat screen). */
@Composable
internal fun rememberPendingPhoto(key: String): PendingPhoto = viewModel(key = "pending-photo:$key")
