// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.min.android.MainSourceTree
import timber.log.Timber
import uniffi.min_ffi.PeerLink

/**
 * TASK-821 K4: the journal lines the stand reads, as [DiagTree] hands them
 * to the journal (the Rust scrub then turns a hash into `@…`). The scene
 * scripts grep these exact shapes (`scripts/stand/scenes/`).
 */
class StandLinesTest {

    private val self = Thread.currentThread()
    private val lines = mutableListOf<String>()
    private val tree = DiagTree { _, _, text -> if (Thread.currentThread() === self) lines += text }

    @Before
    fun plant() = Timber.plant(tree)

    @After
    fun uproot() = Timber.uproot(tree)

    @Test
    fun nearby_left_names_the_peer_as_one_hex_run_with_its_link_cause_and_times() {
        StandLines.nearbyLeft("A3F91C278E40AA01", PeerLink.WIFI, LeaveReason.DISCONNECT, 22_000, 0)
        StandLines.nearbyLeft("a3f9", PeerLink.BLE, LeaveReason.LIFETIME, 528_000, 1)
        assertEquals(
            listOf(
                "nearby left a3f91c278e40aa01 link=WIFI reason=DISCONNECT after_ms=22000 links=0",
                // Too short for the scrub to take as an identifier: hidden, not written.
                "nearby left <arg> link=BLE reason=LIFETIME after_ms=528000 links=1",
            ),
            lines,
        )
    }

    @Test
    fun links_up_names_each_transport() {
        StandLines.linksUp(setOf(PeerLink.WIFI, PeerLink.TCP))
        StandLines.linksUp(emptySet())
        assertEquals(
            listOf("nearby links wifi=true ble=false tcp=true", "nearby links wifi=false ble=false tcp=false"),
            lines,
        )
    }

    @Test
    fun history_writes_the_rows_and_both_times() {
        StandLines.history(500, 812, 640)
        assertEquals(listOf("history items=500 ms=812 ffi_ms=640"), lines)
    }

    @Test
    fun app_start_names_the_build_with_a_g_before_the_hash() {
        StandLines.appStart()
        assertEquals(lines.toString(), 1, lines.size)
        assertTrue(lines.single(), Regex("""^app \S+ \(\d+\) build \S+$""").matches(lines.single()))
        assertEquals("g6d04e3a4b", StandLines.buildWord("6d04e3a4b"))
        assertEquals("unknown", StandLines.buildWord("unknown"))
        assertEquals("", StandLines.buildWord(""))
    }

    /**
     * The lines of the view model and the app start are written there, not
     * in a test's reach: their call sites are counted in the source, with
     * the roster's calls as the live control of the count.
     */
    @Test
    fun every_line_has_its_call_site() {
        fun calls(file: String, call: String): Int =
            MainSourceTree.countOf(MainSourceTree.masked(MainSourceTree.file(file).readText()), call)
        assertTrue("control: the roster writes departures", calls("service/NearbyRoster.kt", "StandLines.nearbyLeft(") >= 2)
        assertEquals(1, calls("service/NodeViewModel.kt", "StandLines.history("))
        assertEquals(1, calls("service/NodeViewModel.kt", "StandLines.linksUp("))
        assertEquals(1, calls("MinApp.kt", "StandLines.appStart("))
    }
}
