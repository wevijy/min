// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * ANDROID-IFACE-PICKER-DUPLICATED-IN-KOTLIN: правило выбора интерфейса.
 *
 * До дедупликации выбор жил в двух копиях и **не был покрыт ничем** — обе
 * реализации вызывали `NetworkInterface.getNetworkInterfaces()`, которого в
 * plain-JVM нет. Правило вынесено в чистую [chooseInterfaceName] именно
 * поэтому: перечисление остаётся системным, а выбор проверяется.
 *
 * Границы: перечисление интерфейсов ([pickWifiInterface]) здесь НЕ
 * проверяется — только правило, применяемое к уже собранному списку.
 */
class WifiInterfacePickerTest {

    @Test
    fun without_link_local_v6_nothing_is_chosen() {
        // Интерфейс без fe80::* для AutoInterface бесполезен: адресация
        // строится на link-local.
        assertNull(
            chooseInterfaceName(
                listOf(
                    WifiCandidate("eth0", hasLinkLocalV6 = false),
                    WifiCandidate("wlan0", hasLinkLocalV6 = false),
                ),
            ),
        )
    }

    @Test
    fun empty_list_is_null() {
        assertNull(chooseInterfaceName(emptyList()))
    }

    @Test
    fun wlan_wins_over_other_names() {
        // Порядок в списке против приоритета имени: wlan0 идёт вторым, но
        // должен победить — иначе на телефоне с активным rmnet (сотовая
        // связь) mesh поднялся бы не на том интерфейсе.
        assertEquals(
            "wlan0",
            chooseInterfaceName(
                listOf(
                    WifiCandidate("rmnet0", hasLinkLocalV6 = true),
                    WifiCandidate("wlan0", hasLinkLocalV6 = true),
                ),
            ),
        )
    }

    @Test
    fun non_wlan_is_taken_when_no_wlan_present() {
        assertEquals(
            "eth0",
            chooseInterfaceName(listOf(WifiCandidate("eth0", hasLinkLocalV6 = true))),
        )
    }

    @Test
    fun link_local_filter_runs_before_name_priority() {
        // wlan0 без fe80::* НЕ должен обойти пригодный eth0: приоритет имени
        // применяется к уже отфильтрованным, а не наоборот.
        assertEquals(
            "eth0",
            chooseInterfaceName(
                listOf(
                    WifiCandidate("wlan0", hasLinkLocalV6 = false),
                    WifiCandidate("eth0", hasLinkLocalV6 = true),
                ),
            ),
        )
    }

    @Test
    fun order_is_stable_among_equally_ranked() {
        // Два wlan-интерфейса (wlan0 + wlan1 на некоторых прошивках):
        // побеждает первый по списку, а не случайный — иначе выбор плавал бы
        // между перезапусками, и «не тот интерфейс» читалось бы как флейк.
        assertEquals(
            "wlan0",
            chooseInterfaceName(
                listOf(
                    WifiCandidate("wlan0", hasLinkLocalV6 = true),
                    WifiCandidate("wlan1", hasLinkLocalV6 = true),
                ),
            ),
        )
    }
}
