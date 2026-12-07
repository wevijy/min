// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.service.BleBlocker

/**
 * TASK-454: the search card shows each transport as a pill and one hint
 * line, for every state of the Wi-Fi switch and of what stops the BLE
 * radio. TASK-579: Bluetooth has no switch, so its pill reads on or not
 * working, never off, and the card never says search is off.
 */
class SearchHeroModelTest {

    @Test
    fun both_on() {
        val hero = searchHero(wifiOn = true, bleBlocker = null)
        assertEquals(SearchHeroModel(PillState.ON, PillState.ON, HeroHint.Searching), hero)
        assertTrue(hero.searching)
    }

    @Test
    fun wifi_off_leaves_bluetooth_searching() {
        val hero = searchHero(wifiOn = false, bleBlocker = null)
        assertEquals(SearchHeroModel(PillState.OFF, PillState.ON, HeroHint.Searching), hero)
        assertTrue(hero.searching)
    }

    @Test
    fun bluetooth_down_with_wifi_on_names_the_reason_and_keeps_searching() {
        val blockers = listOf(BleBlocker.NO_PERMISSION, BleBlocker.ADAPTER_OFF, BleBlocker.LOCATION_OFF)
        for (blocker in blockers) {
            val hero = searchHero(wifiOn = true, bleBlocker = blocker)
            assertEquals(
                "$blocker",
                SearchHeroModel(PillState.ON, PillState.DOWN, HeroHint.BleDown(blocker, viaWifi = true), blocker),
                hero,
            )
            assertTrue("$blocker", hero.searching)
        }
    }

    @Test
    fun bluetooth_down_alone_names_the_reason_and_searches_nothing() {
        val blockers = listOf(BleBlocker.NO_PERMISSION, BleBlocker.ADAPTER_OFF, BleBlocker.LOCATION_OFF)
        for (blocker in blockers) {
            val hero = searchHero(wifiOn = false, bleBlocker = blocker)
            assertEquals(
                "$blocker",
                SearchHeroModel(PillState.OFF, PillState.DOWN, HeroHint.BleDown(blocker, viaWifi = false), blocker),
                hero,
            )
            assertFalse("$blocker", hero.searching)
        }
    }

    /** No state of the inputs reads Bluetooth as off: there is no switch to turn it back on. */
    @Test
    fun bluetooth_never_reads_off() {
        for (wifi in listOf(true, false)) {
            for (blocker in listOf(null) + BleBlocker.entries) {
                assertTrue("$wifi $blocker", searchHero(wifi, blocker).ble != PillState.OFF)
            }
        }
    }
}
