// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.os.BatteryManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * `TRANSPORT-BATTERY-AWARE`: [PowerStateReader.fromBatteryExtras] is the
 * pure half — plain JVM, no Robolectric/mockk in this project — of the
 * source feeding `NodeApi.setPowerState`. `metered` isn't part of these
 * extras (it comes from `ConnectivityManager` in [PowerStateReader.read]),
 * hence every expectation below pins it to the fail-closed `true`.
 */
class PowerStateReaderTest {

    @Test
    fun charging_status_reads_as_charging() {
        val r = PowerStateReader.fromBatteryExtras(
            status = BatteryManager.BATTERY_STATUS_CHARGING,
            level = 40,
            scale = 100,
        )
        assertEquals(PowerReading(charging = true, batteryPercent = 40, metered = true), r)
    }

    @Test
    fun full_status_reads_as_charging() {
        val r = PowerStateReader.fromBatteryExtras(
            status = BatteryManager.BATTERY_STATUS_FULL,
            level = 100,
            scale = 100,
        )
        assertEquals(PowerReading(charging = true, batteryPercent = 100, metered = true), r)
    }

    @Test
    fun discharging_status_reads_as_not_charging() {
        val r = PowerStateReader.fromBatteryExtras(
            status = BatteryManager.BATTERY_STATUS_DISCHARGING,
            level = 70,
            scale = 100,
        )
        assertEquals(PowerReading(charging = false, batteryPercent = 70, metered = true), r)
    }

    @Test
    fun level_and_scale_combine_to_a_percent() {
        // 3 of 5 = 60%, not the raw level.
        val r = PowerStateReader.fromBatteryExtras(
            status = BatteryManager.BATTERY_STATUS_NOT_CHARGING,
            level = 3,
            scale = 5,
        )
        assertEquals(60, r?.batteryPercent)
    }

    @Test
    fun missing_level_is_unknown_not_zero_percent() {
        val r = PowerStateReader.fromBatteryExtras(
            status = BatteryManager.BATTERY_STATUS_DISCHARGING,
            level = -1,
            scale = 100,
        )
        assertNull("missing EXTRA_LEVEL must read as unknown, not 0%", r)
    }

    @Test
    fun missing_scale_is_unknown_not_zero_percent() {
        val r = PowerStateReader.fromBatteryExtras(
            status = BatteryManager.BATTERY_STATUS_DISCHARGING,
            level = 50,
            scale = -1,
        )
        assertNull("missing EXTRA_SCALE must read as unknown, not a div-by-zero 0%", r)
    }

    @Test
    fun unknown_status_reads_as_not_charging() {
        val r = PowerStateReader.fromBatteryExtras(
            status = BatteryManager.BATTERY_STATUS_UNKNOWN,
            level = 20,
            scale = 100,
        )
        assertEquals(false, r?.charging)
    }
}
