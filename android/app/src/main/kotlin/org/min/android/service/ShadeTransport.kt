// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.widget.RemoteViews
import androidx.annotation.DrawableRes
import androidx.annotation.LayoutRes
import androidx.annotation.StringRes
import kotlinx.coroutines.flow.MutableSharedFlow
import org.min.android.MainActivity
import org.min.android.R
import org.min.android.ui.nearby.PillState
import org.min.android.ui.nearby.pillStateText
import org.min.android.ui.nearby.searchHero

/**
 * TASK-456: what a transport button of the service notification does on a
 * tap. TASK-579: the buttons are indicators, not switches — Bluetooth has
 * no switch, and Wi-Fi's lives only in Settings → Network.
 */
sealed interface ShadeTap {
    /** Open Min. */
    data object OpenMin : ShadeTap

    /** Bluetooth is on in Min but [blocker] stops it: remove the blocker. */
    data class FixBle(val blocker: BleBlocker) : ShadeTap
}

/**
 * TASK-456: one transport button of the service notification: an [icon]
 * whose shape tells the state, and "Wi-Fi · on" ([name] and [state]) for
 * TalkBack.
 */
data class ShadeButton(
    @StringRes val name: Int,
    @StringRes val state: Int,
    @DrawableRes val icon: Int,
    val tap: ShadeTap,
)

/** TASK-456: what the service notification shows: its title, its text and the transport buttons. */
internal data class ServiceNotice(val title: String, val text: String, val buttons: List<ShadeButton>)

/**
 * TASK-456: the Wi-Fi and Bluetooth buttons, read off the same model as the
 * Nearby pills ([searchHero]), so the two never disagree: Bluetooth blocked
 * reads "not working", and its tap removes the blocker. Any other tap opens
 * Min (TASK-579).
 */
fun shadeButtons(wifiOn: Boolean, bleBlocker: BleBlocker?): List<ShadeButton> {
    val hero = searchHero(wifiOn, bleBlocker)
    val blocker = hero.bleBlocker
    val bleTap = if (hero.bleFixable && blocker != null) ShadeTap.FixBle(blocker) else ShadeTap.OpenMin
    return listOf(
        ShadeButton(R.string.nearby_link_wifi, pillStateText(hero.wifi), wifiIcon(hero.wifi), ShadeTap.OpenMin),
        ShadeButton(R.string.nearby_link_ble, pillStateText(hero.ble), bleIcon(hero.ble), bleTap),
    )
}

// The state shows in the shape, not only in a colour: struck through when
// off, with a "!" when on but not working (Wi-Fi never is).
@DrawableRes
private fun wifiIcon(state: PillState): Int =
    if (state == PillState.OFF) R.drawable.ic_shade_wifi_off else R.drawable.ic_shade_wifi_on

@DrawableRes
private fun bleIcon(state: PillState): Int =
    if (state == PillState.DOWN) R.drawable.ic_shade_ble_down else R.drawable.ic_shade_ble_on

/**
 * The transports after a tap on the [wifi] button (else the Bluetooth one):
 * that one flips, the other stays — the pills' `setTransport(!wifiOn, bleOn)`.
 */
fun shadeToggle(wifi: Boolean, wifiOn: Boolean, bleOn: Boolean): Pair<Boolean, Boolean> =
    if (wifi) !wifiOn to bleOn else wifiOn to !bleOn

/** The button's text, as the pill writes it: "Wi-Fi · on". */
fun shadeLabel(context: Context, button: ShadeButton): String =
    context.getString(button.name) + context.getString(R.string.nearby_pill_separator) + context.getString(button.state)

/**
 * The service notification's line: the link state. TASK-579: Bluetooth is
 * always on in Min, so the "nothing on, turn something on" line of TASK-479
 * and the failed-tap lines of TASK-480 have nothing left to say.
 */
internal fun serviceNoticeLine(context: Context, reconnecting: Boolean, peers: Int): String = when {
    reconnecting -> context.getString(R.string.svc_reconnecting)
    peers == 0 -> context.getString(R.string.svc_notif_idle)
    else -> context.getString(R.string.svc_peers, peers)
}

/** TASK-456: the notification's [layout] (collapsed or expanded) filled from [notice]. */
internal fun shadeViews(
    context: Context,
    @LayoutRes layout: Int,
    notice: ServiceNotice,
    tapIntent: (ShadeTap) -> PendingIntent,
    stopIntent: PendingIntent,
): RemoteViews = RemoteViews(context.packageName, layout).apply {
    // Every text from here, none from the layout: the system inflates it in
    // its own locale, and Min's per-app one would be lost. A view the
    // collapsed layout lacks (the title) is skipped by the system.
    setTextViewText(R.id.notif_title, notice.title)
    setTextViewText(R.id.notif_text, notice.text)
    val (wifi, ble) = notice.buttons
    for ((id, button) in listOf(R.id.notif_wifi to wifi, R.id.notif_ble to ble)) {
        setImageViewResource(id, button.icon)
        setContentDescription(id, shadeLabel(context, button))
        setOnClickPendingIntent(id, tapIntent(button.tap))
    }
    setContentDescription(R.id.notif_stop, context.getString(R.string.svc_stop))
    setOnClickPendingIntent(R.id.notif_stop, stopIntent)
}

/** TASK-579: where a tap on an indicator leads — Min, brought to the front as it was left. */
fun shadeOpenIntent(context: Context): Intent =
    Intent(context, MainActivity::class.java)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)

/**
 * TASK-456: where a tap removes [blocker], as the Nearby pill does
 * (`rememberBleFix`): the system question to turn Bluetooth on, the location
 * settings, or Min itself to ask for the permission — a service cannot.
 */
fun shadeFixIntent(context: Context, blocker: BleBlocker): Intent = when (blocker) {
    BleBlocker.ADAPTER_OFF -> bluetoothEnableRequest()
    BleBlocker.LOCATION_OFF -> Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
    BleBlocker.RADIO_FAILED -> Intent(Settings.ACTION_BLUETOOTH_SETTINGS)
    // NEW_TASK alone only brings a running Min to the front and drops the
    // intent (seen on the emulator); SINGLE_TOP hands it to onNewIntent.
    BleBlocker.NO_PERMISSION, BleBlocker.NO_ADAPTER ->
        Intent(context, MainActivity::class.java)
            .putExtra(MainActivity.EXTRA_FIX_BLE, true)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
}.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

/**
 * TASK-456: transports a notification button set, for the view model
 * alive meanwhile; one created later reads them from prefs.
 */
internal object ShadeTransport {
    /**
     * TASK-517: [tcpNodes] — the TCP nodes that run, when [MinService] settled
     * an apply on what runs; `null` leaves them as they are (a shade tap).
     */
    data class Applied(val wifi: Boolean, val ble: Boolean, val tcpNodes: List<String>? = null)

    val applied = MutableSharedFlow<Applied>(extraBufferCapacity = 8)
}
