// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-456: the Wi-Fi and Bluetooth buttons of the service notification
 * read and act as the Nearby pills do (TASK-454): name and state, a tap
 * switches that one transport, and Bluetooth that is on but blocked says
 * "not working" and a tap removes the blocker instead of pretending.
 */
@RunWith(RobolectricTestRunner::class)
class ShadeTransportTest {

    private val context get() = RuntimeEnvironment.getApplication()

    @Test
    fun both_off_read_off_and_switch() {
        val (wifi, ble) = shadeButtons(wifiOn = false, bleOn = false, bleBlocker = null)
        assertEquals(ShadeButton(R.string.nearby_link_wifi, R.string.nearby_pill_off, ShadeTap.ToggleWifi), wifi)
        assertEquals(ShadeButton(R.string.nearby_link_ble, R.string.nearby_pill_off, ShadeTap.ToggleBle), ble)
    }

    @Test
    fun both_on_read_on() {
        val (wifi, ble) = shadeButtons(wifiOn = true, bleOn = true, bleBlocker = null)
        assertEquals(R.string.nearby_pill_on, wifi.state)
        assertEquals(R.string.nearby_pill_on, ble.state)
        assertEquals(ShadeTap.ToggleBle, ble.tap)
    }

    @Test
    fun blocked_bluetooth_reads_not_working_and_a_tap_fixes() {
        for (blocker in listOf(BleBlocker.ADAPTER_OFF, BleBlocker.NO_PERMISSION, BleBlocker.LOCATION_OFF)) {
            val ble = shadeButtons(wifiOn = true, bleOn = true, bleBlocker = blocker)[1]
            assertEquals(blocker.name, R.string.nearby_pill_down, ble.state)
            assertEquals(blocker.name, ShadeTap.FixBle(blocker), ble.tap)
        }
    }

    @Test
    fun no_adapter_has_nothing_to_fix_so_a_tap_switches() {
        val ble = shadeButtons(wifiOn = false, bleOn = true, bleBlocker = BleBlocker.NO_ADAPTER)[1]
        assertEquals(R.string.nearby_pill_down, ble.state)
        assertEquals(ShadeTap.ToggleBle, ble.tap)
    }

    @Test
    fun a_blocker_while_bluetooth_is_off_in_min_does_not_show() {
        // As the pill: off in Min reads "off", and a tap turns it on in Min.
        val ble = shadeButtons(wifiOn = false, bleOn = false, bleBlocker = BleBlocker.ADAPTER_OFF)[1]
        assertEquals(R.string.nearby_pill_off, ble.state)
        assertEquals(ShadeTap.ToggleBle, ble.tap)
    }

    @Test
    fun a_toggle_switches_only_its_own_transport() {
        assertEquals(true to true, shadeToggle(wifi = true, wifiOn = false, bleOn = true))
        assertEquals(false to true, shadeToggle(wifi = true, wifiOn = true, bleOn = true))
        assertEquals(true to false, shadeToggle(wifi = false, wifiOn = true, bleOn = true))
        assertEquals(false to true, shadeToggle(wifi = false, wifiOn = false, bleOn = false))
    }

    // `nearby_pill_separator` ends in a no-break space.
    @Test
    fun the_label_is_name_and_state() {
        val (wifi, ble) = shadeButtons(wifiOn = true, bleOn = true, bleBlocker = BleBlocker.ADAPTER_OFF)
        assertEquals("Wi-Fi ·\u00A0on", shadeLabel(context, wifi))
        assertEquals("Bluetooth ·\u00A0not working", shadeLabel(context, ble))
    }

    @Test
    @Config(qualifiers = "ru")
    fun the_russian_label_is_name_and_state() {
        val (wifi, ble) = shadeButtons(wifiOn = false, bleOn = true, bleBlocker = null)
        assertEquals("Wi-Fi ·\u00A0выкл", shadeLabel(context, wifi))
        assertEquals("Bluetooth ·\u00A0вкл", shadeLabel(context, ble))
    }
}
