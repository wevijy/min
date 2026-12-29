// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.service.bleBlocker
import org.min.android.service.missingBlePermissions
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.softFill

/*
 * TASK-690, screen 2 «Связь рядом» (design page onboarding-v1, 2.1/2.2). It
 * took the place of TASK-435's "You help the network": the statement stays
 * (decided 2026-12-07: relay has no full off, so it is said, not asked), the
 * relay's cost moved to Settings → Network, where it is changed, and the
 * system questions that used to come bare after onboarding are announced
 * here and asked by its button.
 */

/**
 * One system question screen 2 announces, in the order `MainActivity`'s
 * start chain asks them: notifications, then the BLE grant, then turning
 * Bluetooth on. The BLE grant is "nearby devices" from Android 12 and the
 * location before it ([org.min.android.service.blePermissions]).
 */
internal enum class ConnectAsk(@StringRes val label: Int, @StringRes val why: Int, val icon: ImageVector) {
    NOTIFICATIONS(R.string.onb_connect_notif, R.string.onb_connect_notif_why, MinIcons.Bell),
    NEARBY_DEVICES(R.string.onb_connect_nearby, R.string.onb_connect_nearby_why, MinIcons.Nearby),
    LOCATION(R.string.onb_connect_location, R.string.onb_connect_location_why, MinIcons.Nearby),
    BLUETOOTH(R.string.onb_connect_bluetooth, R.string.onb_connect_bluetooth_why, MinIcons.Bluetooth),
}

/**
 * The questions the chain will ask on [sdk], given what is in place:
 * [notificationsGranted], [blePermissionMissing] and [blocker] (the
 * Bluetooth switch is asked about only when it is the one thing left, as
 * [org.min.android.service.shouldAskBluetoothEnableAtStart] does — with the
 * grant missing it is announced too, since the chain reaches it once the
 * grant is given).
 */
internal fun connectAsks(
    sdk: Int,
    notificationsGranted: Boolean,
    blePermissionMissing: Boolean,
    blocker: BleBlocker?,
    adapterOff: Boolean,
): List<ConnectAsk> = buildList {
    if (sdk >= Build.VERSION_CODES.TIRAMISU && !notificationsGranted) add(ConnectAsk.NOTIFICATIONS)
    if (blePermissionMissing) add(if (sdk >= Build.VERSION_CODES.S) ConnectAsk.NEARBY_DEVICES else ConnectAsk.LOCATION)
    if (blocker == BleBlocker.ADAPTER_OFF || (blePermissionMissing && adapterOff)) add(ConnectAsk.BLUETOOTH)
}

private fun connectAsksNow(context: Context): List<ConnectAsk> {
    val notifications = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? android.bluetooth.BluetoothManager)?.adapter
    return connectAsks(
        sdk = Build.VERSION.SDK_INT,
        notificationsGranted = notifications,
        blePermissionMissing = missingBlePermissions(context).isNotEmpty(),
        blocker = bleBlocker(context),
        // isEnabled needs no permission on API 31+, BLUETOOTH (install-time) before.
        adapterOff = adapter != null && !adapter.isEnabled,
    )
}

/** What screen 2 announces, re-read on every resume — back from each system question. */
@Composable
internal fun rememberConnectAsks(): List<ConnectAsk> {
    val context = LocalContext.current
    var asks by remember { mutableStateOf(connectAsksNow(context)) }
    LifecycleResumeEffect(Unit) {
        asks = connectAsksNow(context)
        onPauseOrDispose {}
    }
    return asks
}

/**
 * Screen 2's body: how Min works in one paragraph, then the questions the
 * phone is about to ask. [extra] sits under them: the place for a future
 * choice row (TASK-659, internet at onboarding) without reworking the screen.
 * TASK-804 (decided 2026-12-16): the "Nearby only / over the internet" choice
 * left it until TASK-659 gives the answer something to do.
 */
@Composable
internal fun OnboardingConnectStep(asks: List<ConnectAsk>, extra: @Composable () -> Unit = {}) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            modifier = Modifier
                .size(ArtSize)
                .clip(CircleShape)
                .background(softFill(MaterialTheme.colorScheme.primary))
                .onboardingTag(OnboardingElement.CONNECT_ART),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                MinIcons.Phones,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(ArtGlyph),
            )
        }
        Spacer(Modifier.height(MinSpacing.s20))
        Text(
            text = stringResource(R.string.onb_connect_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { heading() }.onboardingTag(OnboardingElement.CONNECT_TITLE),
        )
        Spacer(Modifier.height(MinSpacing.s12))
        Text(
            text = stringResource(R.string.onb_connect_body),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.onboardingTag(OnboardingElement.CONNECT_BODY),
        )
        // TASK-659 (decided 2026-12-29): no node is built in, so a newcomer is
        // told where the internet comes from.
        Spacer(Modifier.height(MinSpacing.s8))
        Text(
            text = stringResource(R.string.onb_connect_internet),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        if (asks.isNotEmpty()) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(top = MinSpacing.s20).onboardingTag(OnboardingElement.CONNECT_PERMISSIONS),
                verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
            ) {
                Text(
                    text = stringResource(R.string.onb_connect_ask),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
                asks.forEach { ConnectAskRow(it) }
            }
        }
        extra()
    }
}

@Composable
private fun ConnectAskRow(ask: ConnectAsk) {
    val label = stringResource(ask.label)
    val line = stringResource(R.string.onb_connect_row, label, stringResource(ask.why))
    val start = line.indexOf(label)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Icon(ask.icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(RowGlyph))
        Text(
            buildAnnotatedString {
                append(line)
                if (start >= 0) addStyle(SpanStyle(fontWeight = FontWeight.SemiBold), start, start + label.length)
            },
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
    }
}

/**
 * The buttons under [OnboardingConnectStep]: "Allow and continue" runs the
 * system questions, then goes on; with nothing left to ask it only goes on.
 * The line under it says where relay is limited.
 */
@Composable
internal fun OnboardingConnectButtons(asks: List<ConnectAsk>, onContinue: () -> Unit) {
    PillButton(
        text = stringResource(if (asks.isEmpty()) R.string.onb_connect_next else R.string.onb_connect_go),
        onClick = onContinue,
        modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.CONNECT_GO),
        primary = true,
    )
    Text(
        text = stringResource(R.string.onb_connect_limits),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodySmall,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth().onboardingTag(OnboardingElement.CONNECT_LIMITS),
    )
}

private val ArtSize = 88.dp
private val ArtGlyph = 44.dp
private val RowGlyph = 20.dp

@MinPreviews
@Composable
private fun OnboardingConnectPreview() {
    MinPreviewSurface {
        Column(
            modifier = Modifier.padding(horizontal = MinSpacing.s24, vertical = MinSpacing.s24),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        ) {
            OnboardingConnectStep(asks = listOf(ConnectAsk.NOTIFICATIONS, ConnectAsk.NEARBY_DEVICES))
            Spacer(Modifier.height(MinSpacing.s16))
            OnboardingConnectButtons(asks = listOf(ConnectAsk.NOTIFICATIONS), onContinue = {})
        }
    }
}
