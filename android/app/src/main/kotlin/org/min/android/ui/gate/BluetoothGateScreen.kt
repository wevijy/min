// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.gate

import android.os.Build
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.service.BlePermissionAnswer
import org.min.android.service.openAppDetails
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.rememberBleBlocker
import org.min.android.ui.components.rememberBleFix
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.softFill

/**
 * TASK-579 (decided 2026-12-07, "as in Bitchat": either Min with Bluetooth, or
 * no Min): the causes that put the Bluetooth gate up — the ones a person can
 * fix. A phone without Bluetooth has nothing to fix, and a radio the system
 * refused ([BleBlocker.RADIO_FAILED]) is named on Nearby and Network instead
 * of locking the person out of their chats.
 */
fun bluetoothGateBlocker(blocker: BleBlocker?): BleBlocker? =
    blocker?.takeIf { it == BleBlocker.NO_PERMISSION || it == BleBlocker.ADAPTER_OFF || it == BleBlocker.LOCATION_OFF }

/** What the gate's one button does. */
enum class GateAction {
    /** The system permission dialog. */
    ASK_PERMISSION,

    /** Min's page in the system settings: the permission was refused for good. */
    APP_SETTINGS,

    /** The system question "turn Bluetooth on?". */
    ENABLE_BLUETOOTH,

    /** The system location settings (Android 10–11). */
    LOCATION_SETTINGS,
}

/** The action that fixes [blocker]; [refusedForGood] — see [BlePermissionAnswer]. */
fun gateAction(blocker: BleBlocker, refusedForGood: Boolean): GateAction = when (blocker) {
    BleBlocker.NO_PERMISSION -> if (refusedForGood) GateAction.APP_SETTINGS else GateAction.ASK_PERMISSION
    BleBlocker.ADAPTER_OFF -> GateAction.ENABLE_BLUETOOTH
    else -> GateAction.LOCATION_SETTINGS
}

/**
 * The gate's blocker for the composition above the app: re-read on every
 * resume (back from the permission dialog or the settings) and on every
 * Bluetooth or location switch, so the gate goes away by itself.
 */
@Composable
fun rememberBluetoothGateBlocker(): BleBlocker? = bluetoothGateBlocker(rememberBleBlocker(bleOn = true))

/**
 * TASK-579: the screen in place of the app while [blocker] stops Bluetooth:
 * why Min needs it, what stops it now, and one button that fixes that.
 */
@Composable
fun BluetoothGateScreen(blocker: BleBlocker) {
    val context = LocalContext.current
    val fix = rememberBleFix()
    val forGood by BlePermissionAnswer.refusedForGood.collectAsState()
    // A grant from the settings page leaves no answer behind: forget the refusal.
    LaunchedEffect(blocker) { if (blocker != BleBlocker.NO_PERMISSION) BlePermissionAnswer.clear() }
    val action = gateAction(blocker, forGood)
    BluetoothGateContent(
        action = action,
        onAction = {
            if (action == GateAction.APP_SETTINGS) openAppDetails(context) else fix(blocker)
        },
    )
}

/** The gate as drawn for [action], without its state, for tests and previews. */
@Composable
internal fun BluetoothGateContent(action: GateAction, onAction: () -> Unit, sdk: Int = Build.VERSION.SDK_INT) {
    // Not locked to portrait: in landscape the column scrolls, and a gate
    // that fits stays centred (the lock screen's pattern).
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = MinSpacing.s32, vertical = MinSpacing.s24),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            modifier = Modifier
                .size(GLYPH_TILE)
                .clip(CircleShape)
                .background(softFill(MaterialTheme.minColors.accent)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                MinIcons.Bluetooth,
                contentDescription = null,
                tint = MaterialTheme.minColors.accent,
                modifier = Modifier.size(GLYPH),
            )
        }
        Spacer(Modifier.height(MinSpacing.s24))
        Text(
            stringResource(R.string.ble_gate_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() },
        )
        Spacer(Modifier.height(MinSpacing.s12))
        Text(
            stringResource(R.string.ble_gate_body),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyLarge,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(MinSpacing.s24))
        Text(
            stringResource(gateCauseText(action, sdk)),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(MinSpacing.s20))
        PillButton(
            text = stringResource(gateButtonText(action)),
            onClick = onAction,
            primary = true,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

/**
 * What stops Bluetooth now, in the person's words. Up to Android 11 the
 * permission Android asks for is location, and the text says why.
 */
@StringRes
internal fun gateCauseText(action: GateAction, sdk: Int): Int {
    val oldAndroid = sdk < Build.VERSION_CODES.S
    return when (action) {
        GateAction.ASK_PERMISSION -> if (oldAndroid) R.string.ble_gate_ask_location else R.string.ble_gate_ask_nearby
        GateAction.APP_SETTINGS -> if (oldAndroid) R.string.ble_gate_denied_location else R.string.ble_gate_denied_nearby
        GateAction.ENABLE_BLUETOOTH -> R.string.ble_gate_adapter_off
        GateAction.LOCATION_SETTINGS -> R.string.ble_gate_location_off
    }
}

@StringRes
internal fun gateButtonText(action: GateAction): Int = when (action) {
    GateAction.ASK_PERMISSION -> R.string.ble_gate_btn_allow
    GateAction.APP_SETTINGS -> R.string.ble_gate_btn_settings
    GateAction.ENABLE_BLUETOOTH -> R.string.ble_gate_btn_enable
    GateAction.LOCATION_SETTINGS -> R.string.ble_gate_btn_location
}

private val GLYPH_TILE = 72.dp
private val GLYPH = 32.dp

@MinPreviews
@Composable
private fun BluetoothGateAdapterOffPreview() {
    MinPreviewSurface { BluetoothGateContent(GateAction.ENABLE_BLUETOOTH, onAction = {}) }
}

@MinPreviews
@Composable
private fun BluetoothGateRefusedPreview() {
    MinPreviewSurface { BluetoothGateContent(GateAction.APP_SETTINGS, onAction = {}) }
}
