// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.min.android.R
import org.min.android.service.MINUTE_MS
import org.min.android.service.VisibleNeighbour
import org.min.android.service.VisibleWindowUi
import org.min.android.ui.components.TonalButton
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-657 «Быть видимым» (decisions 2026-12-16): one card on Nearby.
 * Off: the button opens a window of 10 minutes. On: the code the
 * neighbours see, big, the minutes left and «Выключить раньше». Below, the
 * visible neighbours, «Кто-то рядом · код», by the rules of TASK-406: only
 * direct neighbours, gone with their link or their window.
 *
 * Step 1: a neighbour's row shows the code; sending it a request over the
 * window (TASK-581) is the next step of the task.
 */
@Composable
internal fun VisibleSection(
    own: VisibleWindowUi?,
    neighbours: List<VisibleNeighbour>,
    onStart: () -> Unit,
    onStop: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(own, neighbours) {
        while (own != null || neighbours.isNotEmpty()) {
            now = System.currentTimeMillis()
            delay(TICK_MS)
        }
    }
    VisibleSectionBody(own, neighbours, now, onStart, onStop, modifier)
}

/** How often the minutes left are read again. */
private const val TICK_MS = 1_000L

/** Minutes left until [untilMs] at [nowMs], rounded up; 0 when over. */
internal fun minutesLeft(untilMs: Long, nowMs: Long): Int =
    if (untilMs <= nowMs) 0 else ((untilMs - nowMs + MINUTE_MS - 1) / MINUTE_MS).toInt()

/** The code as the screen writes it: two groups of three, `7K4-FQX`. */
internal fun spacedCode(code: String): String =
    if (code.length == 6) "${code.take(3)}-${code.drop(3)}" else code

/** The card's content at [nowMs], apart from its clock so previews and tests pin it. */
@Composable
internal fun VisibleSectionBody(
    own: VisibleWindowUi?,
    neighbours: List<VisibleNeighbour>,
    nowMs: Long,
    onStart: () -> Unit,
    onStop: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val live = own?.takeIf { minutesLeft(it.untilMs, nowMs) > 0 }
    val shown = neighbours.filter { minutesLeft(it.untilMs, nowMs) > 0 }
    Column(
        modifier = modifier
            .padding(horizontal = MinSpacing.s12)
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.card)
            .padding(MinSpacing.s16),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        if (live == null) {
            Text(
                stringResource(R.string.visible_title),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleSmall,
                modifier = Modifier.semantics { heading() },
            )
            Text(
                stringResource(R.string.visible_hint),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
            TonalButton(stringResource(R.string.visible_start), onClick = onStart, wide = true)
        } else {
            val left = minutesLeft(live.untilMs, nowMs)
            Text(
                pluralStringResource(R.plurals.visible_on_title, left, left),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleSmall,
                modifier = Modifier.semantics { heading() },
            )
            val codeLabel = stringResource(R.string.visible_code_label, live.code)
            Text(
                spacedCode(live.code),
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.displaySmall,
                modifier = Modifier.semantics { contentDescription = codeLabel },
            )
            Text(
                stringResource(R.string.visible_on_hint),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
            TextButton(onClick = onStop) { Text(stringResource(R.string.visible_stop)) }
        }
        shown.forEach { n ->
            key(n.addr) { NeighbourRow(n, minutesLeft(n.untilMs, nowMs)) }
        }
    }
}

/** «Кто-то рядом · 7K4-FQX», and the minutes its window has left. */
@Composable
private fun NeighbourRow(n: VisibleNeighbour, left: Int) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(top = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                stringResource(R.string.visible_someone, spacedCode(n.code)),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                pluralStringResource(R.plurals.visible_someone_left, left, left),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

private const val PREVIEW_NOW = 1_700_000_000_000L

@MinPreviews
@Composable
private fun VisibleSectionOffPreview() {
    MinPreviewSurface {
        VisibleSectionBody(null, emptyList(), PREVIEW_NOW, onStart = {}, onStop = {})
    }
}

@MinPreviews
@Composable
private fun VisibleSectionOnPreview() {
    MinPreviewSurface {
        VisibleSectionBody(
            VisibleWindowUi("7K4FQX", PREVIEW_NOW + 9 * MINUTE_MS + 30_000),
            listOf(VisibleNeighbour("ble://01", "M2R8TA", PREVIEW_NOW + 4 * MINUTE_MS)),
            PREVIEW_NOW,
            onStart = {},
            onStop = {},
        )
    }
}

@MinPreviews
@Composable
private fun VisibleSectionNeighbourPreview() {
    MinPreviewSurface {
        VisibleSectionBody(
            null,
            listOf(VisibleNeighbour("ble://01", "M2R8TA", PREVIEW_NOW + 7 * MINUTE_MS)),
            PREVIEW_NOW,
            onStart = {},
            onStop = {},
        )
    }
}
