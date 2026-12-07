// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-435: the relay conditions model — what a fresh install relays under,
 * what a stored value reads back as, and the record the core's gate gets.
 */
@RunWith(RobolectricTestRunner::class)
class RelayConditionsTest {

    /** A fresh install: off the charger above 20 %, TCP only over an unmetered network. */
    @Test
    fun defaults_are_the_former_gate_minus_the_wifi_demand() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        assertEquals(RelayConditions(false, 20, false), app.relayConditions)
        assertEquals(RelayConditions(), app.relayConditions)
        // TASK-579 (decided 2026-12-07): relay itself is on for a fresh account.
        assertTrue("relay itself", app.relayForwarding)
    }

    /**
     * Decided 2026-12-07: the threshold goes no higher than 40 %, so that a
     * phone does not stop helping the network at 90 % charge.
     */
    @Test
    fun the_slider_offers_zero_to_forty_by_five_and_the_default_among_them() {
        assertEquals((0..40 step 5).toList(), RelayConditions.THRESHOLDS)
        assert(RelayConditions.DEFAULT_THRESHOLD in RelayConditions.THRESHOLDS)
    }

    /** Each field survives the round trip through prefs on its own. */
    @Test
    fun every_field_is_persisted() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        for (c in listOf(
            RelayConditions(onlyWhenCharging = true),
            RelayConditions(minBatteryPercent = 30),
            RelayConditions(minBatteryPercent = 40),
            RelayConditions(tcpOverMetered = true),
            RelayConditions(true, 35, true),
        )) {
            app.relayConditions = c
            assertEquals(c, app.relayConditions)
        }
    }

    /** A threshold the setting no longer offers must not reach the gate as is. */
    @Test
    fun an_unknown_stored_threshold_reads_as_the_default() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        // 45..90 were offered before the 40 % cap: such a stored value falls back too.
        for (stored in listOf(-1, 3, 19, 21, 45, 50, 90, 100, 255)) {
            app.prefs.edit().putInt(MinApp.KEY_RELAY_MIN_BATTERY, stored).commit()
            assertEquals("stored $stored", 20, app.relayConditions.minBatteryPercent)
        }
        // Control: an offered value is read as stored, so the 20 above is not a constant.
        for (offered in RelayConditions.THRESHOLDS) {
            app.prefs.edit().putInt(MinApp.KEY_RELAY_MIN_BATTERY, offered).commit()
            assertEquals(offered, app.relayConditions.minBatteryPercent)
        }
    }

    @Test
    fun the_ffi_record_carries_every_field() {
        val prefs = RelayConditions(onlyWhenCharging = true, minBatteryPercent = 35, tcpOverMetered = true).toFfi()
        assertEquals(true, prefs.onlyWhenCharging)
        assertEquals(35.toUByte(), prefs.minBatteryPercent)
        assertEquals(true, prefs.tcpOverMetered)
        val defaults = RelayConditions().toFfi()
        assertEquals(false, defaults.onlyWhenCharging)
        assertEquals(20.toUByte(), defaults.minBatteryPercent)
        assertEquals(false, defaults.tcpOverMetered)
    }
}
