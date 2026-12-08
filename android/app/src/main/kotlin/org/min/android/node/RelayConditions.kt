// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

/**
 * TASK-435: the user's conditions for relaying other people's messages, the
 * settings half of the core's gate (`min_node::power::RelayPrefs`).
 *
 * Battery: while charging always; off the charger only above
 * [minBatteryPercent], and never when [onlyWhenCharging]. The battery
 * condition holds for every interface. A TCP node over a metered network
 * (mobile data) additionally needs budget left: TASK-666, at most
 * [meteredBudgetMb] MB of other people's traffic per local day, counted by
 * the core. Bluetooth and the local Wi-Fi cost no traffic and need nothing
 * more.
 */
data class RelayConditions(
    val onlyWhenCharging: Boolean = false,
    val minBatteryPercent: Int = DEFAULT_THRESHOLD,
    val meteredBudgetMb: Int = DEFAULT_BUDGET_MB,
) {
    /** The FFI record the core's gate reads. */
    fun toFfi(): uniffi.min_ffi.RelayPrefs = uniffi.min_ffi.RelayPrefs(
        onlyWhenCharging = onlyWhenCharging,
        minBatteryPercent = minBatteryPercent.toUByte(),
        meteredBudgetBytes = meteredBudgetMb.toULong() * BYTES_PER_MB.toULong(),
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

        /**
         * TASK-666: the daily budget before the user types one, MB. An
         * assumption until the relay's traffic is measured on a phone.
         */
        const val DEFAULT_BUDGET_MB = 50

        /** The largest budget the field takes, MB: five digits. */
        const val MAX_BUDGET_MB = 99_999

        /** A megabyte as Android's own data counters show it (SI). */
        const val BYTES_PER_MB = 1_000_000L

        /** A stored budget outside the field's range reads as the default. */
        fun budget(stored: Int): Int = if (stored in 0..MAX_BUDGET_MB) stored else DEFAULT_BUDGET_MB

        /**
         * TASK-666: what to hand the node of [today]'s metered relay with a
         * push — the count kept from the node's last answer, if it is of
         * today; a new day starts from nothing.
         */
        fun meteredSeed(savedDay: Long, savedBytes: Long, today: Long): Long =
            if (savedDay == today) savedBytes else 0L
    }
}
