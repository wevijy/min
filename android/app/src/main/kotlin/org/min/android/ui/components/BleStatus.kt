// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.app.Activity
import org.min.android.ui.theme.MinSpacing
import android.bluetooth.BluetoothAdapter
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.location.LocationManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LifecycleStartEffect
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.service.BlePermissionAnswer
import org.min.android.service.BleRadioHealth
import org.min.android.service.BluetoothStateReceiver
import org.min.android.service.bleBlocker
import org.min.android.service.bluetoothEnableRequest
import org.min.android.service.missingBlePermissions
import org.min.android.service.withRadioFailure
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * TASK-395: what stops the BLE radio while the toggle is on, re-read every
 * time the screen resumes (back from the permission dialog or the system
 * Bluetooth settings). Restarting the radio once the blocker is gone is
 * `MainActivity`'s job, not the screen's.
 *
 * TASK-462: also re-read on every adapter state change while the screen is
 * started — Bluetooth switched from the system shade does not pause the
 * activity, and the screen kept saying "on" until the next resume.
 *
 * TASK-521: and a radio the system refused ([BleRadioHealth]) is named the
 * moment its callback says so, after any system cause.
 *
 * TASK-579: and on the location switch, which stops the scan up to Android
 * 11 ([BleBlocker.LOCATION_OFF]) and is flipped from the shade as well.
 */
@Composable
fun rememberBleBlocker(bleOn: Boolean): BleBlocker? {
    val context = LocalContext.current
    val radioFailed by BleRadioHealth.failed.collectAsState()
    var blocker by remember { mutableStateOf(if (bleOn) bleBlocker(context) else null) }
    LifecycleResumeEffect(bleOn) {
        blocker = if (bleOn) bleBlocker(context) else null
        onPauseOrDispose {}
    }
    LifecycleStartEffect(bleOn) {
        val receiver = BluetoothStateReceiver { blocker = if (bleOn) bleBlocker(context) else null }
        val location = object : android.content.BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                blocker = if (bleOn) bleBlocker(context) else null
            }
        }
        // Protected system broadcasts, registered as `MinService` does.
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED,
        )
        ContextCompat.registerReceiver(
            context,
            location,
            IntentFilter(LocationManager.MODE_CHANGED_ACTION),
            ContextCompat.RECEIVER_EXPORTED,
        )
        onStopOrDispose {
            context.unregisterReceiver(receiver)
            context.unregisterReceiver(location)
        }
    }
    return if (bleOn) withRadioFailure(blocker, radioFailed) else null
}

/** The text that names [blocker] and what a tap does about it. */
@StringRes
fun bleBlockerText(blocker: BleBlocker): Int = when (blocker) {
    BleBlocker.NO_ADAPTER -> R.string.ble_blocker_no_adapter
    BleBlocker.ADAPTER_OFF -> R.string.ble_blocker_off
    BleBlocker.NO_PERMISSION -> R.string.ble_blocker_no_permission
    BleBlocker.LOCATION_OFF -> R.string.ble_blocker_location_off
    BleBlocker.RADIO_FAILED -> R.string.ble_blocker_radio_failed
}

/**
 * The action that removes a blocker: the permission dialog, the system
 * question to turn Bluetooth on, or the location settings. Nothing to do
 * about a missing adapter.
 */
@Composable
fun rememberBleFix(): (BleBlocker) -> Unit {
    val context = LocalContext.current
    // The screen resumes and re-reads the blocker; TASK-579: a refusal for
    // good is kept, so the Bluetooth gate offers the settings instead.
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { answer ->
        val activity = context.findActivity()
        BlePermissionAnswer.record(answer) { activity != null && ActivityCompat.shouldShowRequestPermissionRationale(activity, it) }
    }
    // TASK-450: a tap asks whatever the start was told before, and its
    // answer is what the next start goes by.
    val enable = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        MinApp.from(context).bluetoothEnableDeclined = it.resultCode != Activity.RESULT_OK
    }
    return { blocker ->
        when (blocker) {
            BleBlocker.NO_PERMISSION -> ask.launch(missingBlePermissions(context).toTypedArray())
            BleBlocker.ADAPTER_OFF -> try {
                enable.launch(bluetoothEnableRequest())
            } catch (e: ActivityNotFoundException) {
                Timber.w(e, "no Bluetooth enable activity")
                openSettings(context, Settings.ACTION_BLUETOOTH_SETTINGS)
            }
            BleBlocker.LOCATION_OFF -> openSettings(context, Settings.ACTION_LOCATION_SOURCE_SETTINGS)
            // TASK-521: the person switches Bluetooth off and on there.
            BleBlocker.RADIO_FAILED -> openSettings(context, Settings.ACTION_BLUETOOTH_SETTINGS)
            BleBlocker.NO_ADAPTER -> Unit
        }
    }
}

/** The activity behind a composable's context (a sheet or a theme wraps it). */
internal tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is android.content.ContextWrapper -> baseContext.findActivity()
    else -> null
}

private fun openSettings(context: Context, action: String) {
    try {
        context.startActivity(Intent(action))
    } catch (e: ActivityNotFoundException) {
        Timber.w(e, "no settings screen for %s", action)
    }
}

/** One line under the Bluetooth toggle: why it is not running, tap to fix. */
@Composable
fun BleBlockerRow(blocker: BleBlocker, onFix: (BleBlocker) -> Unit, modifier: Modifier = Modifier) {
    val fixable = blocker != BleBlocker.NO_ADAPTER
    Text(
        stringResource(bleBlockerText(blocker)),
        color = MaterialTheme.minColors.warn,
        style = MaterialTheme.typography.bodySmall,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .then(if (fixable) Modifier.clickable(role = Role.Button) { onFix(blocker) } else Modifier)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
    )
}

@MinPreviews
@Composable
private fun BleBlockerRowPreview() {
    MinPreviewSurface {
        Column {
            BleBlocker.entries.forEach { BleBlockerRow(blocker = it, onFix = {}) }
        }
    }
}
