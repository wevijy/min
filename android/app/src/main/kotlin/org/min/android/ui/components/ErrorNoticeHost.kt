// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.rememberMinHaptics
import androidx.annotation.StringRes
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarData
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarVisuals
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinPreviews

/**
 * TASK-516: the errors the open screens show themselves, next to the
 * control that started the action. A screen declares its set with
 * [ShowsErrorsInline] while it is composed; [ErrorNoticeHost] leaves those
 * to it and shows every other one.
 */
class InlineErrors {
    private val owners = mutableStateListOf<Set<Int>>()

    /** Whether an open screen shows [error] itself. */
    operator fun contains(@StringRes error: Int): Boolean = owners.any { error in it }

    internal fun add(errors: Set<Int>) {
        owners += errors
    }

    internal fun remove(errors: Set<Int>) {
        owners.remove(errors)
    }
}

/** The registry of [InlineErrors] for the screens under one [ErrorNoticeHost]. */
val LocalInlineErrors = staticCompositionLocalOf { InlineErrors() }

/**
 * TASK-516: this screen shows [errors] itself (the transport switches of
 * "Nearby" and "Network" show theirs under the switch); the notice host
 * leaves them to it while the screen is composed.
 */
@Composable
fun ShowsErrorsInline(errors: Set<Int>) {
    val registry = LocalInlineErrors.current
    DisposableEffect(registry, errors) {
        registry.add(errors)
        onDispose { registry.remove(errors) }
    }
}

/**
 * TASK-516: the one place a failure left in `NodeUiState.error` is shown,
 * composed once over every screen (`MinNavGraph`). Chats, the chat list and
 * the group screens draw no error of their own, so a failed send, delete,
 * forget or group change was never seen. The host takes each new [error]
 * once, hands it back with [onShown] (the slot is cleared, so it does not
 * come again on the next screen), and shows it as a snackbar with a close
 * action that stays until closed (TASK-554). An error an open screen shows
 * itself ([ShowsErrorsInline]) is left in the slot for that screen.
 *
 * TASK-719 (design audit №7): it also shows every [MinNotices] notice — the
 * result of an action — as a short snackbar, in place of the system toast.
 */
@Composable
fun ErrorNoticeHost(
    @StringRes error: Int?,
    onShown: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val inline = LocalInlineErrors.current
    val resources = LocalResources.current
    val shown by rememberUpdatedState(onShown)
    val host = remember { SnackbarHostState() }
    var notice by remember { mutableStateOf<Int?>(null) }
    // TASK-658: a failure or refusal shown here is felt as well.
    val haptics = rememberMinHaptics()
    // Keyed on the error alone: a screen that showed it inline and then
    // closed does not hand it over as a late snackbar.
    LaunchedEffect(error) {
        if (error == null || error in inline) return@LaunchedEffect
        notice = error
        haptics.play(MinHaptic.Failure)
        shown()
    }
    LaunchedEffect(notice) {
        val text = notice ?: return@LaunchedEffect
        // TASK-554: a failure stays until it is closed. A timed snackbar
        // (`Long`, about 10 s) was gone before a user who looked away saw it.
        host.showSnackbar(resources.getString(text), withDismissAction = true, duration = SnackbarDuration.Indefinite)
        notice = null
    }
    LaunchedEffect(Unit) {
        MinNotices.notices.collect { said -> host.showSnackbar(said, duration = SnackbarDuration.Short) }
    }
    MinSnackbarHost(host, modifier)
}

/**
 * TASK-719 (design audit №56): Min's snackbar — the card's corners instead of
 * Material's 4 dp; the colours are the theme's inverse roles, set in `Theme.kt`.
 * Every snackbar of the app is drawn by this host.
 */
@Composable
fun MinSnackbarHost(host: SnackbarHostState, modifier: Modifier = Modifier) {
    SnackbarHost(host, modifier) { data -> Snackbar(data, shape = MinShapes.card) }
}

/** The snackbar [ErrorNoticeHost] shows, as [MinSnackbarHost] draws it. */
@MinPreviews
@Composable
private fun ErrorNoticePreview() {
    val text = stringResource(R.string.err_forget_contact)
    val data = remember(text) {
        object : SnackbarData {
            override val visuals = object : SnackbarVisuals {
                override val message = text
                override val actionLabel: String? = null
                override val withDismissAction = true
                override val duration = SnackbarDuration.Indefinite
            }
            override fun performAction() {}
            override fun dismiss() {}
        }
    }
    MinPreviewSurface {
        Box(Modifier.padding(vertical = MinSpacing.s24)) { Snackbar(data, shape = MinShapes.card) }
    }
}
