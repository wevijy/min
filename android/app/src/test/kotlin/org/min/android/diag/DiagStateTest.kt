// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Test
import org.min.android.service.BleBlocker

/**
 * TASK-464: the state line through the journal's own filter ([DiagTree]).
 * The links it counts carry raw addresses, and the raw call holds them, so
 * the absence check is not vacuous.
 */
class DiagStateTest {

    private val links = setOf(
        "udp://[fe80::1%3]",
        "ble://0011223344556677",
        "ble://8899aabbccddeeff",
        "tcp://10.0.0.7:4242",
    )

    private fun state(up: Boolean = true, blocker: BleBlocker? = BleBlocker.ADAPTER_OFF, links: Set<String> = this.links) =
        DiagState.of(wifi = true, ble = true, tcp = 1, up = up, radio = false, blocker = blocker, batteryExempt = false, links = links)

    @Test
    fun the_line_carries_counts_flags_and_the_blocker_name_only() {
        val lines = mutableListOf<String>()
        val tree = DiagTree { _, _, text -> lines += text }
        val s = state()
        tree.i(DiagState.TEMPLATE, *s.args())
        tree.i(DiagState.TEMPLATE, *state(blocker = null).args())
        assertEquals(
            listOf(
                "state wifi=true ble=true tcp=1 up=true radio=false ble_blocker=ADAPTER_OFF battery_exempt=false " +
                    "auto_peers=1 ble_peers=2 tcp_peers=1",
                "state wifi=true ble=true tcp=1 up=true radio=false ble_blocker=null battery_exempt=false " +
                    "auto_peers=1 ble_peers=2 tcp_peers=1",
            ),
            lines,
        )
        for (line in lines) {
            assertFalse(line, line.contains("10.0.0.7") || line.contains("fe80") || line.contains("0011"))
        }
    }

    @Test
    fun links_coming_and_going_do_not_change_the_key_and_the_state_does() {
        assertEquals(state().key, state(links = emptySet()).key)
        assertNotEquals(state().key, state(up = false).key)
    }
}
