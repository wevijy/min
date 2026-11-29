// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import androidx.compose.animation.core.animateFloatAsState
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.contacts.CardButton
import org.min.android.ui.contacts.CardPrimaryButton
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-398, artboard `Exchange`: one tap moves both cards. The ring carries
 * the percent and "stage N of 5"; under it, what to do now, the five stages
 * and, once the tap is over, the contact it brought.
 *
 * [progress] `null` — the phones have not met; [result] `null` — the tap is
 * not over. [peer] — the contact the tap imported, if any. Split into small
 * composables because one big one runs past the 256-register limit.
 */
@Composable
internal fun ExchangePanel(
    progress: ExchangeProgress?,
    result: ExchangeResult?,
    peer: NfcNotice.Added?,
    onCancel: () -> Unit,
    onOpenChat: (hash: String, name: String) -> Unit,
    onAnother: () -> Unit,
) {
    val label = peer?.let { it.name.ifBlank { it.hashHex.take(8) } }
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        ExchangeRing(progress, done = result == ExchangeResult.MUTUAL)
        ExchangeHeadline(progress, result, label)
        if (progress != null) StageList(progress)
        when {
            result == null && progress != null ->
                CardButton(null, stringResource(R.string.nfc_cancel), onCancel, Modifier.fillMaxWidth())

            result != null -> {
                if (peer != null && label != null) PeerCard(label)
                // TASK-414 (artboard `Tap2Done`): "Message" and "Another one" side by side.
                // TASK-559: the card sheet's own buttons, as on the scan and link panes.
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
                    if (peer != null && label != null) {
                        CardPrimaryButton(
                            MinIcons.Chat,
                            stringResource(R.string.btn_write),
                            { onOpenChat(peer.hashHex, label) },
                            Modifier.weight(1f),
                        )
                    }
                    if (result.final) {
                        CardButton(null, stringResource(R.string.nfc_another), onAnother, Modifier.weight(1f))
                    }
                }
            }
        }
    }
}

/** The ring: percent and "stage N of 5", or "done". */
@Composable
private fun ExchangeRing(progress: ExchangeProgress?, done: Boolean) {
    val percent = if (done) 100 else progress?.percent ?: 0
    val shown by animateFloatAsState(percent / 100f, MinMotion.state(), label = "exchange-ring")
    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(RING_SIZE)) {
        CircularProgressIndicator(
            progress = { shown },
            modifier = Modifier
                .size(RING_SIZE)
                // The value the ring settles on, not the animation frame.
                .semantics { progressBarRangeInfo = ProgressBarRangeInfo(percent / 100f, 0f..1f) },
            color = MaterialTheme.colorScheme.primary,
            trackColor = MaterialTheme.minColors.surface2,
            strokeWidth = RING_STROKE,
            strokeCap = StrokeCap.Round,
            gapSize = 0.dp,
        )
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                stringResource(R.string.nfc_ring_percent, percent),
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.displaySmall,
            )
            val caption = when {
                done -> stringResource(R.string.nfc_ring_done)
                progress != null -> stringResource(R.string.nfc_ring_stage, progress.number, progress.stages.size)
                else -> null
            }
            caption?.let {
                Text(it, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

/** What to do now, or how the tap ended. Announced as it changes. */
@Composable
private fun ExchangeHeadline(progress: ExchangeProgress?, result: ExchangeResult?, label: String?) {
    val who = label ?: ""
    val (title, body) = when (result) {
        null -> if (progress == null) {
            stringResource(R.string.nfc_ready_title) to stringResource(R.string.nfc_ready_body)
        } else {
            stringResource(R.string.nfc_running_title) to stringResource(R.string.nfc_running_body)
        }
        ExchangeResult.MUTUAL -> stringResource(R.string.nfc_done_title) to stringResource(R.string.nfc_done_body)
        ExchangeResult.THEIRS_ONLY_RETRY ->
            stringResource(R.string.nfc_result_theirs_title, who) to stringResource(R.string.nfc_result_theirs_retry)
        ExchangeResult.THEIRS_ONLY_OLD_PEER ->
            stringResource(R.string.nfc_result_theirs_title, who) to stringResource(R.string.nfc_result_theirs_old)
        ExchangeResult.OURS_ONLY_RETRY ->
            stringResource(R.string.nfc_result_ours_title) to stringResource(R.string.nfc_result_ours_retry)
        ExchangeResult.OURS_ONLY_OLD_PEER ->
            stringResource(R.string.nfc_result_ours_title) to stringResource(R.string.nfc_result_ours_old)
    }
    Column(
        modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Text(
            title,
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
        )
        Text(
            body,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
    }
}

private enum class StageState { DONE, NOW, NEXT }

/** The five stages in the order they run on this phone. */
@Composable
private fun StageList(progress: ExchangeProgress) {
    val at = progress.number - 1
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
        progress.stages.forEachIndexed { i, stage ->
            val state = when {
                i < at || progress.stage == ExchangeStage.DONE -> StageState.DONE
                i == at -> StageState.NOW
                else -> StageState.NEXT
            }
            val parts = if (stage == progress.stage && progress.total > 0) {
                pluralStringResource(R.plurals.nfc_stage_parts, progress.total, progress.done, progress.total)
            } else {
                null
            }
            StageRow(stageLabel(stage), parts, state)
        }
    }
}

@Composable
private fun stageLabel(stage: ExchangeStage): String = stringResource(
    when (stage) {
        ExchangeStage.FOUND -> R.string.nfc_stage_found
        ExchangeStage.RECEIVING -> R.string.nfc_stage_receiving
        ExchangeStage.SENDING -> R.string.nfc_stage_sending
        ExchangeStage.CHECKING -> R.string.nfc_stage_checking
        ExchangeStage.DONE -> R.string.nfc_stage_done
    },
)

@Composable
private fun StageRow(label: String, parts: String?, state: StageState) {
    val stateWord = stringResource(
        when (state) {
            StageState.DONE -> R.string.nfc_stage_state_done
            StageState.NOW -> R.string.nfc_stage_state_now
            StageState.NEXT -> R.string.nfc_stage_state_next
        },
    )
    Row(
        modifier = Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        StageMark(state, Modifier.clearAndSetSemantics { contentDescription = stateWord })
        Column(Modifier.weight(1f)) {
            Text(
                label,
                color = if (state == StageState.NEXT) MaterialTheme.minColors.text3 else MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.bodyLarge,
            )
            parts?.let {
                Text(it, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun StageMark(state: StageState, modifier: Modifier) {
    val box = modifier.size(MARK_SIZE)
    when (state) {
        StageState.DONE -> Box(
            box.background(MaterialTheme.minColors.ok, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                Icons.Filled.Check,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.background,
                modifier = Modifier.size(14.dp),
            )
        }

        StageState.NOW -> Box(box.border(2.dp, MaterialTheme.colorScheme.primary, CircleShape), contentAlignment = Alignment.Center) {
            Box(Modifier.size(8.dp).background(MaterialTheme.colorScheme.primary, CircleShape))
        }

        StageState.NEXT -> Box(box.border(2.dp, MaterialTheme.colorScheme.outline, CircleShape))
    }
}

/** The contact the tap brought: avatar, name, "in contacts · keys verified" (an NFC import verifies). */
@Composable
private fun PeerCard(label: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface, MinShapes.card)
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.card)
            .padding(MinSpacing.s12)
            .semantics(mergeDescendants = true) {},
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Avatar(name = label, size = 44.dp)
        Column(Modifier.weight(1f)) {
            Text(
                label,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                stringResource(R.string.nfc_peer_verified),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

private val RING_SIZE = 196.dp
private val RING_STROKE = 10.dp
private val MARK_SIZE = 22.dp

@MinPreviews
@Composable
private fun ExchangePanelIdlePreview() {
    MinPreviewSurface { PanelPreview(progress = null, result = null, peer = null) }
}

@MinPreviews
@Composable
private fun ExchangePanelRunningPreview() {
    MinPreviewSurface {
        PanelPreview(ExchangeProgress(ExchangeRole.READER, ExchangeStage.RECEIVING, 6, 9), result = null, peer = null)
    }
}

@MinPreviews
@Composable
private fun ExchangePanelDonePreview() {
    MinPreviewSurface {
        PanelPreview(
            ExchangeProgress(ExchangeRole.CARD, ExchangeStage.DONE),
            ExchangeResult.MUTUAL,
            NfcNotice.Added("Екатерина Константинопольская", "7c02e91a44d5bb0211223344", CardSource.NFC),
        )
    }
}

@MinPreviews
@Composable
private fun ExchangePanelOldPeerPreview() {
    MinPreviewSurface {
        PanelPreview(
            ExchangeProgress(ExchangeRole.CARD, ExchangeStage.SENDING, 30, 30),
            ExchangeResult.OURS_ONLY_OLD_PEER,
            peer = null,
        )
    }
}

@Composable
private fun PanelPreview(progress: ExchangeProgress?, result: ExchangeResult?, peer: NfcNotice.Added?) {
    Column(Modifier.padding(MinSpacing.s16)) {
        ExchangePanel(progress, result, peer, onCancel = {}, onOpenChat = { _, _ -> }, onAnother = {})
    }
}
