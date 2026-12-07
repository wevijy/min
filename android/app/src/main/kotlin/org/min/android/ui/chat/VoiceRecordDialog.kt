// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.theme.HapticOnTurn
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.rememberMinHaptics
import android.os.SystemClock
import org.min.android.ui.theme.MinSpacing
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.min.android.R
import org.min.android.media.VOICE_RECORD_LIMIT_MS
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * MSGR-VOICE: modal dialog for recording a voice note.
 *
 * Lifecycle:
 *  1. The dialog appears → requests the RECORD_AUDIO permission (if not granted).
 *  2. On grant → recording starts automatically (VoiceRecorder.start).
 *  3. The UI shows the current duration and the time left; the "Send"
 *     button stops recording and calls [onSend] with (filename, bytes).
 *     At [VoiceRecording.limitMs] the recording stops and goes out the
 *     same way (TASK-415).
 *  4. Dismiss / "Cancel" → recorder.cancel(), the file is deleted.
 */
@Composable
fun VoiceRecordDialog(
    onSend: (String, ByteArray) -> Unit,
    onDismiss: () -> Unit,
) {
    val ctx = LocalContext.current
    val send by rememberUpdatedState(onSend)
    val dismiss by rememberUpdatedState(onDismiss)
    val session = remember {
        VoiceRecording(VoiceRecorder(ctx).asCapture(), SystemClock::elapsedRealtime, { name, bytes -> send(name, bytes) })
    }
    var recording by remember { mutableStateOf(false) }
    var permissionDenied by remember { mutableStateOf(false) }
    var elapsedMs by remember { mutableLongStateOf(0L) }
    // TASK-518 (3): a microphone that would not start, or an empty clip, is said here.
    var failure by remember { mutableStateOf<VoiceFailure?>(null) }
    // TASK-658: the microphone opening, the stop to send, a thrown-away
    // recording and a failure are each felt.
    val haptics = rememberMinHaptics()
    HapticOnTurn(recording, MinHaptic.RecordStart)
    HapticOnTurn(failure != null, MinHaptic.Failure)

    val askPerm = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            recording = session.begin()
            failure = session.failure
        } else {
            permissionDenied = true
        }
    }

    LaunchedEffect(Unit) {
        val granted = ctx.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED
        if (granted) {
            recording = session.begin()
            failure = session.failure
        } else {
            askPerm.launch(android.Manifest.permission.RECORD_AUDIO)
        }
    }

    /** The recording ended: close on a sent clip, stay open to say why otherwise. */
    fun ended() {
        failure = session.failure
        if (failure == null) dismiss() else recording = false
    }

    // TASK-190: elapsed time is read from the clock; adding 100 ms per
    // delay(100) fell behind by the time each wake-up took. TASK-415: the
    // tick that reaches the limit has already sent the clip.
    LaunchedEffect(recording) {
        if (!recording) return@LaunchedEffect
        while (true) {
            elapsedMs = session.tick()
            if (!session.recording) {
                ended()
                return@LaunchedEffect
            }
            delay(100)
        }
    }

    DisposableEffect(Unit) {
        onDispose { session.cancel() }
    }

    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-190: a stray tap beside the sheet, a swipe or Back no longer
        // throws a recording away; only «Cancel» does.
        dismissible = !recording,
        title = { Text(stringResource(R.string.voice_record_title)) },
        text = { VoiceRecordBody(permissionDenied, failure, recording, elapsedMs, session.limitMs) },
        confirmButton = {
            DialogPrimaryButton(
                onClick = {
                    haptics.play(MinHaptic.RecordStop)
                    session.finish()
                    ended()
                },
                enabled = recording,
            ) { Text(stringResource(R.string.voice_record_send)) }
        },
        dismissButton = {
            DialogGhostButton(
                onClick = {
                    if (recording) haptics.play(MinHaptic.RecordCancel)
                    onDismiss()
                },
            ) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

/** The time recorded, the time left before the limit, and the hint. */
@Composable
private fun VoiceRecordBody(
    permissionDenied: Boolean,
    failure: VoiceFailure?,
    recording: Boolean,
    elapsedMs: Long,
    limitMs: Long,
) {
    Column {
        if (failure != null) {
            Text(
                stringResource(
                    when (failure) {
                        VoiceFailure.MIC_BUSY -> R.string.voice_record_start_failed
                        VoiceFailure.NOTHING_RECORDED -> R.string.voice_record_empty
                    },
                ),
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.error,
            )
            return@Column
        }
        Text(
            if (permissionDenied) stringResource(R.string.voice_record_perm_denied)
            else if (recording) formatElapsed(elapsedMs)
            else stringResource(R.string.voice_record_starting),
            style = MaterialTheme.typography.titleLarge,
        )
        if (recording) {
            val left = secondsLeft(elapsedMs, limitMs)
            Text(
                stringResource(R.string.voice_record_left, formatElapsed(left * 1000)),
                style = MaterialTheme.typography.bodyMedium,
                // The last minute is said in the accent: the stop is near.
                color = if (left <= LAST_MINUTE_S) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        }
        Spacer(Modifier.height(MinSpacing.s8))
        Text(
            stringResource(R.string.voice_record_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@MinPreviews
@Composable
private fun VoiceRecordBodyPreview() {
    MinPreviewSurface {
        Column(Modifier.padding(MinSpacing.s24), verticalArrangement = Arrangement.spacedBy(MinSpacing.s24)) {
            VoiceRecordBody(false, null, recording = true, elapsedMs = 83_000L, limitMs = VOICE_RECORD_LIMIT_MS)
            VoiceRecordBody(false, null, recording = true, elapsedMs = 571_400L, limitMs = VOICE_RECORD_LIMIT_MS)
            VoiceRecordBody(false, VoiceFailure.MIC_BUSY, recording = false, elapsedMs = 0L, limitMs = VOICE_RECORD_LIMIT_MS)
        }
    }
}

/** From when the time left is drawn in the accent. */
private const val LAST_MINUTE_S = 60L

private fun formatElapsed(ms: Long): String {
    val totalSec = ms / 1000
    val m = totalSec / 60
    val s = totalSec % 60
    return "%d:%02d".format(m, s)
}
