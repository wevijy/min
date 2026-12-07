// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import org.min.android.ui.components.OneWaySwipe
import org.min.android.ui.components.oneWaySwipe
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.rememberMinHaptics
import kotlin.math.roundToInt

/** TASK-656: a released row stays open once it has shown half its actions. */
internal fun rowSwipeOpens(offsetPx: Float, revealPx: Float): Boolean = revealPx > 0f && offsetPx >= revealPx / 2

/** One action under a chat row: what [RowSwipeActions] draws and runs. */
internal class RowAction(
    val label: String,
    val icon: ImageVector,
    val fill: Color,
    val ink: Color,
    val onClick: () -> Unit,
)

/** The width of one action under a row. */
private val ACTION_WIDTH = 80.dp

/**
 * TASK-656: a chat row dragged toward the end edge shows the actions the
 * row's long-press menu already has. Toward the end only: the start
 * direction belongs to the tab pager (Chats is its first page, so the pager
 * never wants an end-ward drag here), and an open row takes both ways so it
 * can be closed by hand.
 */
internal class RowSwipe(scope: CoroutineScope, private val revealPx: Float) : OneWaySwipe(scope) {
    val isOpen: Boolean get() = offset > 0f

    override fun takes(overSlop: Float): Boolean = overSlop > 0f || isOpen

    /** TASK-658: the drag crossed the point where letting go leaves the row open. */
    var onArmed: () -> Unit = {}

    override fun next(current: Float, delta: Float): Float {
        val moved = (current + delta).coerceIn(0f, revealPx)
        if (!rowSwipeOpens(current, revealPx) && rowSwipeOpens(moved, revealPx)) onArmed()
        return moved
    }

    override fun restAt(offset: Float): Float = if (rowSwipeOpens(offset, revealPx)) revealPx else 0f

    fun close() = settle(0f)
}

@Composable
internal fun rememberRowSwipe(actions: Int): RowSwipe {
    val scope = rememberCoroutineScope()
    val density = LocalDensity.current
    val haptics = rememberMinHaptics()
    return remember(scope, density, actions) {
        with(density) { RowSwipe(scope, (ACTION_WIDTH * actions).toPx()) }
    }.apply { onArmed = { haptics.play(MinHaptic.SwipeThreshold) } }
}

/** The row follows [swipe] over its actions; give it an opaque background after this. */
internal fun Modifier.rowSwipe(swipe: RowSwipe, rtl: Boolean): Modifier =
    offset { IntOffset(swipe.offset.roundToInt(), 0) }.oneWaySwipe(swipe, rtl)

/**
 * The actions behind a row, at its start edge; composed only while the row
 * is pulled aside, so TalkBack does not find buttons hidden under it (its
 * path to them is the long-press menu, which has them all).
 */
@Composable
internal fun RowSwipeActions(swipe: RowSwipe, actions: List<RowAction>, modifier: Modifier = Modifier) {
    if (!swipe.isOpen) return
    Row(modifier, horizontalArrangement = Arrangement.Start) {
        actions.forEach { action ->
            Column(
                modifier = Modifier
                    .width(ACTION_WIDTH)
                    .fillMaxHeight()
                    .background(action.fill)
                    .clickable(role = Role.Button) {
                        swipe.close()
                        action.onClick()
                    }
                    .padding(horizontal = MinSpacing.s4),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(MinSpacing.s4, Alignment.CenterVertically),
            ) {
                Icon(action.icon, contentDescription = null, tint = action.ink, modifier = Modifier.size(22.dp))
                Text(
                    action.label,
                    color = action.ink,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
