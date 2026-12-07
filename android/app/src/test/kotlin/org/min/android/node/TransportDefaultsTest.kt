// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import android.content.Context
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-579 (decided 2026-12-07): a fresh account — and a restore from a copy,
 * which carries no phone settings and so starts from the same defaults —
 * runs with Wi-Fi, Bluetooth and "help the network" on. A new account used to
 * land in Chats connected to nothing (TASK-570).
 */
@RunWith(RobolectricTestRunner::class)
class TransportDefaultsTest {

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    @Test
    fun fresh_account_starts_with_local_transports_on() {
        assertTrue("Wi-Fi", app.wifiOn)
        assertTrue("Bluetooth", app.bleOn)
        assertTrue("help the network", app.relayForwarding)
        // The node's first start reads relay from the file, not from prefs.
        assertEquals(
            "[transport]\nmode = \"on\"\n",
            File(app.filesDir, NodeConfig.FILE_NAME).readText(),
        )
    }

    /**
     * Bluetooth is a condition of using Min, with no switch: an off-state an
     * earlier version stored does not survive the update. Wi-Fi keeps its
     * switch in Settings → Network, so its stored off-state stands (control).
     */
    @Test
    fun stored_bluetooth_off_does_not_survive_the_update() {
        app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("ble_on", false)
            .putBoolean("wifi_on", false)
            .commit()
        assertTrue("Bluetooth", app.bleOn)
        assertFalse("Wi-Fi keeps the user's choice", app.wifiOn)
    }

    /**
     * Decided 2026-12-07: everyone helps the network; Settings offer limits
     * (battery, mobile data), not a full off. A "Not now" an earlier version
     * stored does not survive the update, and the node's file says relay on.
     */
    @Test
    fun stored_relay_off_does_not_survive_the_update() {
        app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("relay_forwarding", false)
            .commit()
        assertTrue("help the network", app.relayForwarding)
        NodeConfig.write(app.filesDir, app.relayForwarding)
        assertEquals("[transport]\nmode = \"on\"\n", File(app.filesDir, NodeConfig.FILE_NAME).readText())
    }
}
