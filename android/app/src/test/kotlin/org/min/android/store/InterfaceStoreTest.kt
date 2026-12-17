// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-815 AC#5 (decided 2026-12-17): the app-wide S/M/L scale is gone; one
 * slider sets the size of message text, 12–22 sp, 15 by default. A phone
 * that had picked S, M or L keeps what it saw in its chats: S→13, M→15,
 * L→17 — the old scale times bodyLarge's 15 sp, rounded (0.85 × 15 = 12.75,
 * 1.15 × 15 = 17.25).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class InterfaceStoreTest {

    private fun prefs(name: String) = ApplicationProvider.getApplicationContext<Application>()
        .getSharedPreferences(name, Context.MODE_PRIVATE)
        .also { it.edit().clear().commit() }

    @Test
    fun text_size_migrates_from_s_m_l() {
        var checked = 0
        for ((old, sp) in listOf(0 to 13, 1 to 15, 2 to 17)) {
            val p = prefs("iface_migrate_$old")
            p.edit().putInt(InterfaceStore.KEY_TEXT_SIZE, old).commit()
            val store = InterfaceStore(p)
            assertEquals("S/M/L index $old", sp, store.messageTextSp)
            // The new value is stored and the old key gone: a second start
            // reads the size, not the index again.
            assertFalse("old key left behind after $old", p.contains(InterfaceStore.KEY_TEXT_SIZE))
            assertEquals("after a restart, index $old", sp, InterfaceStore(p).messageTextSp)
            checked++
        }
        assertEquals("old values checked", 3, checked)

        // A phone that never touched the setting gets the default.
        assertEquals("no setting", 15, InterfaceStore(prefs("iface_migrate_none")).messageTextSp)

        // A size set by the slider survives a restart, and stays in range.
        val p = prefs("iface_slider")
        InterfaceStore(p).setMessageTextSp(20)
        assertEquals("slider value after a restart", 20, InterfaceStore(p).messageTextSp)
        InterfaceStore(p).setMessageTextSp(40)
        assertEquals("clamped to the top of the range", 22, InterfaceStore(p).messageTextSp)
    }
}
