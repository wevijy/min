// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.widget.RemoteViews
import androidx.annotation.LayoutRes
import kotlinx.coroutines.flow.MutableSharedFlow
import org.min.android.MainActivity
import org.min.android.R
import org.min.android.ui.components.bleBlockerText

/**
 * What a tap on the service notification does. TASK-805 (decided 2026-12-16):
 * the Wi-Fi and Bluetooth buttons (TASK-456, indicators since TASK-579) are
 * gone; the tap on the notification itself opens Min, or removes the
 * Bluetooth blocker its line names.
 */
sealed interface ShadeTap {
    /** Open Min. */
    data object OpenMin : ShadeTap

    /** Bluetooth is on in Min but [blocker] stops it: remove the blocker. */
    data class FixBle(val blocker: BleBlocker) : ShadeTap
}

/** What the service notification shows: its title, its one status line, and what its tap does. */
internal data class ServiceNotice(val title: String, val text: String, val tap: ShadeTap)

/**
 * TASK-805: a blocker a person can remove takes the tap; with none, or one
 * there is nothing to do about (no adapter), the tap opens Min.
 */
fun shadeTap(bleBlocker: BleBlocker?): ShadeTap =
    if (bleBlocker != null && bleBlocker != BleBlocker.NO_ADAPTER) ShadeTap.FixBle(bleBlocker) else ShadeTap.OpenMin

/**
 * TASK-805 (decided 2026-12-16): the notification's one line. A Bluetooth
 * blocker a person can remove is named first, with what a tap does
 * ([bleBlockerText]); then a reconnect; then the people nearby — the links
 * over Bluetooth and the local Wi-Fi ([links] in the `PeerConnected`
 * format); then an internet node alone; else "No connection".
 */
internal fun serviceNoticeLine(context: Context, reconnecting: Boolean, links: Set<String>, bleBlocker: BleBlocker?): String {
    val nearby = links.count { !it.startsWith(TCP_LINK) }
    return when {
        shadeTap(bleBlocker) is ShadeTap.FixBle -> context.getString(bleBlockerText(bleBlocker!!))
        reconnecting -> context.getString(R.string.svc_reconnecting)
        nearby > 0 -> context.resources.getQuantityString(R.plurals.svc_people_nearby, nearby, nearby)
        links.isNotEmpty() -> context.getString(R.string.svc_via_node)
        else -> context.getString(R.string.svc_notif_idle)
    }
}

/** A link to an internet node, not a person nearby (`PeerConnected` addresses). */
private const val TCP_LINK = "tcp://"

/** TASK-456: the notification's [layout] (collapsed or expanded) filled from [notice]. */
internal fun shadeViews(
    context: Context,
    @LayoutRes layout: Int,
    notice: ServiceNotice,
    stopIntent: PendingIntent,
): RemoteViews = RemoteViews(context.packageName, layout).apply {
    // Every text from here, none from the layout: the system inflates it in
    // its own locale, and Min's per-app one would be lost. A view the
    // collapsed layout lacks (the title) is skipped by the system.
    setTextViewText(R.id.notif_title, notice.title)
    setTextViewText(R.id.notif_text, notice.text)
    setContentDescription(R.id.notif_stop, context.getString(R.string.svc_stop))
    setOnClickPendingIntent(R.id.notif_stop, stopIntent)
}

/** TASK-579, TASK-805: where a tap on the notification leads — Min, brought to the front as it was left. */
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
