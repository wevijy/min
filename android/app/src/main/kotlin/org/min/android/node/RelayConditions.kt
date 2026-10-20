// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

/**
 * TASK-435: the user's conditions for relaying other people's messages, the
 * settings half of the core's gate (`min_node::power::RelayPrefs`).
 *
 * Battery: while charging always; off the charger only above
 * [minBatteryPercent], and never when [onlyWhenCharging]. The battery
 * condition holds for every interface. A TCP node additionally needs an
 * unmetered network unless [tcpOverMetered]; Bluetooth and the local Wi-Fi
 * cost no traffic and need nothing more.
 */
data class RelayConditions(
    val onlyWhenCharging: Boolean = false,
    val minBatteryPercent: Int = DEFAULT_THRESHOLD,
    val tcpOverMetered: Boolean = false,
) {
    /** The FFI record the core's gate reads. */
    fun toFfi(): uniffi.min_ffi.RelayPrefs = uniffi.min_ffi.RelayPrefs(
        onlyWhenCharging = onlyWhenCharging,
        minBatteryPercent = minBatteryPercent.toUByte(),
        tcpOverMetered = tcpOverMetered,
    )

    companion object {
        /** The thresholds the setting offers, percent. The comparison is strict ("above"). */
        val THRESHOLDS = listOf(30, 50, 70)

        /** The threshold before the user picks one — the gate's former fixed 50 %. */
        const val DEFAULT_THRESHOLD = 50

        /** A stored threshold the setting no longer offers reads as the default. */
        fun threshold(stored: Int): Int = if (stored in THRESHOLDS) stored else DEFAULT_THRESHOLD
    }
}
