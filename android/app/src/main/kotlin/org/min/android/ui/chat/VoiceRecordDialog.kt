// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.os.SystemClock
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * MSGR-VOICE: modal dialog for recording a voice note.
 *
 * Lifecycle:
 *  1. The dialog appears → requests the RECORD_AUDIO permission (if not granted).
 *  2. On grant → recording starts automatically (VoiceRecorder.start).
 *  3. The UI shows the current duration; the "Stop" button stops recording
 *     and calls [onSend] with (filename, bytes).
 *  4. Dismiss / "Cancel" → recorder.cancel(), the file is deleted.
 */
@Composable
fun VoiceRecordDialog(
    onSend: (String, ByteArray) -> Unit,
    onDismiss: () -> Unit,
) {
    val ctx = LocalContext.current
    val recorder = remember { VoiceRecorder(ctx) }
    var recording by remember { mutableStateOf(false) }
    var permissionDenied by remember { mutableStateOf(false) }
    var elapsedMs by remember { mutableLongStateOf(0L) }

    val askPerm = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            recorder.start().onSuccess { recording = true }
        } else {
            permissionDenied = true
        }
    }

    LaunchedEffect(Unit) {
        val granted = ctx.checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED
        if (granted) {
            recorder.start().onSuccess { recording = true }
        } else {
            askPerm.launch(android.Manifest.permission.RECORD_AUDIO)
        }
    }

    // TASK-190: elapsed time is read from the clock; adding 100 ms per
    // delay(100) fell behind by the time each wake-up took.
    LaunchedEffect(recording) {
        if (!recording) return@LaunchedEffect
        val startedAt = SystemClock.elapsedRealtime() - elapsedMs
        while (true) {
            elapsedMs = SystemClock.elapsedRealtime() - startedAt
            delay(100)
        }
    }

    DisposableEffect(Unit) {
        onDispose { recorder.cancel() }
    }

    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-190: a stray tap beside the sheet, a swipe or Back no longer
        // throws a recording away; only «Cancel» does.
        dismissible = !recording,
        title = { Text(stringResource(R.string.voice_record_title)) },
        text = {
            Column {
                Text(
                    if (permissionDenied) stringResource(R.string.voice_record_perm_denied)
                    else if (recording) formatElapsed(elapsedMs)
                    else stringResource(R.string.voice_record_starting),
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    stringResource(R.string.voice_record_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = {
                    val payload = recorder.stop()
                    if (payload != null) onSend(payload.first, payload.second)
                    onDismiss()
                },
                enabled = recording,
            ) { Text(stringResource(R.string.voice_record_send)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

private fun formatElapsed(ms: Long): String {
    val totalSec = ms / 1000
    val m = totalSec / 60
    val s = totalSec % 60
    return "%d:%02d".format(m, s)
}
