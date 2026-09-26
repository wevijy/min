// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager

/**
 * `TRANSPORT-BATTERY-AWARE`: one `BatteryManager` + `ConnectivityManager`
 * reading, ready to push to the node via
 * [org.min.android.MinApp.setPowerStateAsync]. Gentle-relay condition lives
 * Rust-side (`min_node::power`) — this is only the source, not the gate.
 */
data class PowerReading(val charging: Boolean, val batteryPercent: Int, val onWifi: Boolean)

/**
 * Split on purpose: [fromBatteryExtras] is pure over primitives — no
 * `android.content.Intent`/`BatteryManager` in its signature, so it runs
 * under plain JVM unit tests (this project has no Robolectric/mockk; a
 * framework-typed pure function would just throw "not mocked") — [read] is
 * the I/O wrapper ([Context.registerReceiver] sticky-intent trick + a live
 * connectivity check).
 */
object PowerStateReader {

    /**
     * Interprets the three `ACTION_BATTERY_CHANGED` extras Android always
     * fills on a real device (`EXTRA_STATUS`/`EXTRA_LEVEL`/`EXTRA_SCALE`).
     * `null` level/scale (caller's sentinel for "extra absent") reads as "we
     * don't actually know the level", not as 0% — matching
     * `min_node::power`'s fail-closed-on-unknown design.
     */
    fun fromBatteryExtras(status: Int, level: Int, scale: Int): PowerReading? {
        if (level < 0 || scale <= 0) return null
        val charging =
            status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
        val percent = (level * 100 / scale).coerceIn(0, 100)
        return PowerReading(charging = charging, batteryPercent = percent, onWifi = false)
    }

    private fun onWifi(context: Context): Boolean {
        val cm =
            context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    }

    /** `null` iff [fromBatteryExtras] can't make sense of the battery state. */
    fun read(context: Context): PowerReading? {
        val intent =
            context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
                ?: return null
        val battery =
            fromBatteryExtras(
                status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1),
                level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1),
                scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1),
            ) ?: return null
        return battery.copy(onWifi = onWifi(context))
    }
}
