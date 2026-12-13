// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.ui.components.MinNotices
import android.content.ActivityNotFoundException
import org.min.android.ui.theme.MinSpacing
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.compose.LifecycleResumeEffect
import org.min.android.R
import org.min.android.service.ApkInstall
import org.min.android.service.ApkInstallFailure
import org.min.android.service.ApkInstallState
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import timber.log.Timber

/**
 * TASK-420 (b): the install of a received APK, hosted in `MinNavGraph` with
 * the other global prompts, so it survives leaving the chat and the trip
 * to the system switch. It is composed only behind the app lock, so the
 * install goes on only once the UI is unlocked again.
 */
@Composable
fun ApkInstallDialog(install: ApkInstall) {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    val state by install.state.collectAsState()
    LifecycleResumeEffect(install) {
        install.onResumed()
        onPauseOrDispose { }
    }
    when (val s = state) {
        null -> Unit
        is ApkInstallState.NeedsPermission -> MinDialog(
            onDismissRequest = install::dismiss,
            title = { Text(stringResource(R.string.apk_permission_title)) },
            text = {
                val body = if (s.refused) R.string.apk_permission_refused else R.string.apk_permission_body
                Text(stringResource(body, s.file.name))
            },
            confirmButton = {
                DialogPrimaryButton(onClick = {
                    install.openedSettings()
                    ctx.startActivity(
                        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, "package:${ctx.packageName}".toUri()),
                    )
                }) { Text(stringResource(R.string.apk_permission_open)) }
            },
            dismissButton = {
                DialogGhostButton(onClick = install::dismiss) { Text(stringResource(R.string.cancel)) }
            },
        )
        is ApkInstallState.Writing -> MinDialog(
            onDismissRequest = {},
            dismissible = false,
            title = { Text(stringResource(R.string.apk_writing_title)) },
            text = {
                val done = s.written >= s.file.size
                val fraction = if (s.file.size > 0) s.written.toFloat() / s.file.size else 1f
                Column {
                    Text(
                        if (done) {
                            stringResource(R.string.apk_writing_done)
                        } else {
                            stringResource(R.string.apk_writing_body, s.file.name, (fraction * 100).toInt())
                        },
                    )
                    Spacer(Modifier.height(MinSpacing.s12))
                    LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth())
                }
            },
            confirmButton = {
                DialogGhostButton(onClick = install::cancel) { Text(stringResource(R.string.cancel)) }
            },
        )
        is ApkInstallState.Confirm -> LaunchedEffect(s) {
            try {
                ctx.startActivity(s.intent)
            } catch (e: ActivityNotFoundException) {
                Timber.w(e, "no installer confirmation")
            }
            install.confirmLaunched()
        }
        ApkInstallState.Installed -> LaunchedEffect(s) {
            // TASK-719 (design audit №7): a Min snackbar, not a system toast.
            MinNotices.say(resources.getString(R.string.apk_installed))
            install.dismiss()
        }
        is ApkInstallState.Failed -> MinDialog(
            onDismissRequest = install::dismiss,
            title = { Text(stringResource(R.string.apk_failed_title)) },
            text = {
                val why = stringResource(failureText(s.reason))
                Text(if (s.reason == ApkInstallFailure.INSTALLER && s.detail != null) "$why\n${s.detail}" else why)
            },
            confirmButton = {
                DialogPrimaryButton(onClick = install::dismiss) { Text(stringResource(R.string.apk_ok)) }
            },
        )
    }
}

private fun failureText(reason: ApkInstallFailure): Int = when (reason) {
    ApkInstallFailure.LOCKED -> R.string.apk_failed_locked
    ApkInstallFailure.READ -> R.string.apk_failed_read
    ApkInstallFailure.WRITE -> R.string.apk_failed_write
    ApkInstallFailure.CONFLICT -> R.string.apk_failed_conflict
    ApkInstallFailure.INVALID -> R.string.apk_failed_invalid
    ApkInstallFailure.STORAGE -> R.string.apk_failed_storage
    ApkInstallFailure.INCOMPATIBLE -> R.string.apk_failed_incompatible
    ApkInstallFailure.INSTALLER -> R.string.apk_failed_installer
}
