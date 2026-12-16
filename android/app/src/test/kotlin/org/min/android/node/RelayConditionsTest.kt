// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    /**
     * A fresh install: off the charger above 20 %, and TASK-666 50 MB a day
     * of other people's traffic over mobile data.
     */
    @Test
    fun defaults_are_the_former_gate_minus_the_wifi_demand() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        assertEquals(RelayConditions(20, 50), app.relayConditions)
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
            RelayConditions(minBatteryPercent = 30),
            RelayConditions(minBatteryPercent = 40),
            RelayConditions(meteredBudgetMb = 0),
            RelayConditions(meteredBudgetMb = 200),
            RelayConditions(35, 0),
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
        val prefs = RelayConditions(minBatteryPercent = 35, meteredBudgetMb = 7).toFfi()
        assertEquals(35.toUByte(), prefs.minBatteryPercent)
        assertEquals(7_000_000uL, prefs.meteredBudgetBytes)
        val defaults = RelayConditions().toFfi()
        assertEquals(20.toUByte(), defaults.minBatteryPercent)
        assertEquals(50_000_000uL, defaults.meteredBudgetBytes)
    }

    /** TASK-666: a stored budget outside the field's range reads as the default. */
    @Test
    fun an_unknown_stored_budget_reads_as_the_default() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        for (stored in listOf(-1, 100_000, Int.MAX_VALUE)) {
            app.prefs.edit().putInt(MinApp.KEY_RELAY_METERED_BUDGET_MB, stored).commit()
            assertEquals("stored $stored", 50, app.relayConditions.meteredBudgetMb)
        }
        // Control: the field's own bounds read as stored.
        for (offered in listOf(0, 1, 99_999)) {
            app.prefs.edit().putInt(MinApp.KEY_RELAY_METERED_BUDGET_MB, offered).commit()
            assertEquals(offered, app.relayConditions.meteredBudgetMb)
        }
    }

    /**
     * TASK-666: a push hands the node the kept count only for the day it is
     * of; a new day starts from nothing.
     */
    @Test
    fun the_metered_seed_is_the_kept_count_of_today_only() {
        assertEquals(1234L, RelayConditions.meteredSeed(savedDay = 20_429, savedBytes = 1234, today = 20_429))
        assertEquals(0L, RelayConditions.meteredSeed(savedDay = 20_428, savedBytes = 1234, today = 20_429))
        assertEquals(0L, RelayConditions.meteredSeed(savedDay = -1, savedBytes = 0, today = 20_429))
    }

    /**
     * TASK-811 (decided 2026-12-16): "Only while charging" is gone. A phone that
     * had it on reads the default threshold (the threshold it kept was
     * unused meanwhile); one that had it off keeps its threshold. Either way
     * the key goes.
     */
    @Test
    fun a_stored_only_charging_reads_as_the_default_threshold() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        val retired = "relay_only_charging"
        app.prefs.edit().putBoolean(retired, true).putInt(MinApp.KEY_RELAY_MIN_BATTERY, 35).commit()
        MinApp.migrateRenamedKeys(app.prefs)
        assertEquals("on: the default threshold", RelayConditions.DEFAULT_THRESHOLD, app.relayConditions.minBatteryPercent)
        assertFalse("on: the key goes", app.prefs.contains(retired))
        // Control: off keeps the threshold the person chose, so 20 above is not a constant.
        app.prefs.edit().putBoolean(retired, false).putInt(MinApp.KEY_RELAY_MIN_BATTERY, 35).commit()
        MinApp.migrateRenamedKeys(app.prefs)
        assertEquals("off: the threshold as stored", 35, app.relayConditions.minBatteryPercent)
        assertFalse("off: the key goes", app.prefs.contains(retired))
    }

    /** TASK-666: the node's answer is kept and read back as today's count. */
    @Test
    fun the_node_answer_is_kept_for_today() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        val today = java.time.LocalDate.now().toEpochDay()
        app.noteRelayMeteredToday(today, 4_321)
        assertEquals(4_321L, app.relayMeteredToday.value)
        app.noteRelayMeteredToday(today - 1, 9_999)
        assertEquals("yesterday's count is not today's", 0L, app.relayMeteredToday.value)
    }
}
