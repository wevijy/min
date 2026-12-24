// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.service.RoughUnit
import org.min.android.service.roughTime
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/** TASK-871: [ClockOffNote] for [peerHashHex] while its phone's clock differs from this one's. */
@Composable
internal fun ClockOffNote(peerHashHex: String, peerName: String) {
    val peer = peerHashHex.lowercase()
    val clocks = AppContainer.peerClocks.off
    val offSecs by remember(peer) { clocks.map { it[peer] }.distinctUntilChanged() }
        .collectAsStateWithLifecycle(clocks.value[peer])
    val context = LocalContext.current
    offSecs?.let { secs ->
        ClockOffNote(secs, peerName) {
            runCatching { context.startActivity(Intent(Settings.ACTION_DATE_SETTINGS)) }
        }
    }
}

/**
 * TASK-871: the clocks of the two phones differ, by [offSecs]. Min finds the
 * contact all the same, but the times under the messages are wrong, and only
 * the two people can tell whose clock it is, so it asks both to look. A tap
 * opens this phone's date and time. Quiet colour: nothing is broken.
 */
@Composable
internal fun ClockOffNote(offSecs: Long, peerName: String, onOpenDate: () -> Unit) {
    val rough = roughTime(offSecs)
    val time = when (rough.unit) {
        RoughUnit.MINUTES -> stringResource(R.string.data_minutes, rough.count)
        RoughUnit.HOURS -> stringResource(R.string.data_hours, rough.count)
        RoughUnit.DAYS -> stringResource(R.string.data_days, rough.count)
    }
    Text(
        text = stringResource(R.string.chat_clock_off_note, peerName, time),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier
            .chatTag(ChatElement.CLOCK_OFF)
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(role = Role.Button, onClick = onOpenDate)
            .heightIn(min = MinDimens.touchTarget)
            .wrapContentHeight(Alignment.CenterVertically)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
            .semantics { liveRegion = LiveRegionMode.Polite },
    )
}

@MinPreviews
@Composable
private fun ClockOffNotePreview() {
    MinPreviewSurface { ClockOffNote(5 * 3600L, "Екатерина Константинопольская") {} }
}
