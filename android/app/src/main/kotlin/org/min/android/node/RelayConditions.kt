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
        /**
         * The thresholds the slider offers, percent, every [THRESHOLD_STEP]
         * (decided 2026-10-21: the user picks, not three fixed values). The
         * comparison is strict ("above"). Decided 2026-12-07: no higher than
         * 40 %, so that a phone does not stop helping the network at 90 %
         * charge; a value stored before the cap reads as the default.
         */
        val THRESHOLD_RANGE = 0..40
        const val THRESHOLD_STEP = 5

        /**
         * The threshold before the user picks one. An assumption until the
         * battery is measured on a phone (TASK-579 AC#1).
         */
        const val DEFAULT_THRESHOLD = 20

        /** Every value the slider can produce. */
        val THRESHOLDS: List<Int> = THRESHOLD_RANGE.step(THRESHOLD_STEP).toList()

        /** A stored threshold the slider cannot produce reads as the default. */
        fun threshold(stored: Int): Int = if (stored in THRESHOLDS) stored else DEFAULT_THRESHOLD
    }
}
