// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.service.BleBlocker

/**
 * TASK-454: the search card shows each transport as a pill (on / off / not
 * working) and one hint line, for every combination of the toggles and of
 * what stops the BLE radio.
 */
class SearchHeroModelTest {

    @Test
    fun both_on() {
        val hero = searchHero(wifiOn = true, bleOn = true, bleBlocker = null)
        assertEquals(SearchHeroModel(PillState.ON, PillState.ON, HeroHint.Searching), hero)
        assertTrue(hero.searching)
        assertFalse(hero.off)
    }

    @Test
    fun wifi_only() {
        val hero = searchHero(wifiOn = true, bleOn = false, bleBlocker = null)
        assertEquals(SearchHeroModel(PillState.ON, PillState.OFF, HeroHint.Searching), hero)
        assertTrue(hero.searching)
    }

    @Test
    fun bluetooth_only() {
        val hero = searchHero(wifiOn = false, bleOn = true, bleBlocker = null)
        assertEquals(SearchHeroModel(PillState.OFF, PillState.ON, HeroHint.Searching), hero)
        assertTrue(hero.searching)
    }

    @Test
    fun both_off() {
        val hero = searchHero(wifiOn = false, bleOn = false, bleBlocker = null)
        assertEquals(SearchHeroModel(PillState.OFF, PillState.OFF, HeroHint.Off), hero)
        assertTrue(hero.off)
        assertFalse(hero.searching)
    }

    /** A blocker read before the toggle went off says nothing about an off radio. */
    @Test
    fun a_blocker_does_not_matter_while_bluetooth_is_off() {
        val hero = searchHero(wifiOn = true, bleOn = false, bleBlocker = BleBlocker.ADAPTER_OFF)
        assertEquals(SearchHeroModel(PillState.ON, PillState.OFF, HeroHint.Searching), hero)
    }

    @Test
    fun bluetooth_down_with_wifi_on_names_the_reason_and_keeps_searching() {
        val blockers = listOf(BleBlocker.NO_PERMISSION, BleBlocker.ADAPTER_OFF, BleBlocker.LOCATION_OFF)
        for (blocker in blockers) {
            val hero = searchHero(wifiOn = true, bleOn = true, bleBlocker = blocker)
            assertEquals(
                "$blocker",
                SearchHeroModel(PillState.ON, PillState.DOWN, HeroHint.BleDown(blocker, viaWifi = true), blocker),
                hero,
            )
            assertTrue("$blocker", hero.searching)
            assertFalse("$blocker", hero.off)
        }
    }

    @Test
    fun bluetooth_down_alone_names_the_reason_and_searches_nothing() {
        val blockers = listOf(BleBlocker.NO_PERMISSION, BleBlocker.ADAPTER_OFF, BleBlocker.LOCATION_OFF)
        for (blocker in blockers) {
            val hero = searchHero(wifiOn = false, bleOn = true, bleBlocker = blocker)
            assertEquals(
                "$blocker",
                SearchHeroModel(PillState.OFF, PillState.DOWN, HeroHint.BleDown(blocker, viaWifi = false), blocker),
                hero,
            )
            assertFalse("$blocker", hero.searching)
            assertFalse("$blocker", hero.off)
        }
    }
}
