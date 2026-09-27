// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** In-memory [ContactPrefs] for a plain-JVM test (the app uses SharedPreferences). */
private class FakeHidePrefs : ContactPrefs {
    val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

/** TASK-154: a channel hidden on this device stays hidden across a restart. */
class ChannelHideStoreTest {

    private val a = "0a".repeat(24)
    private val b = "0b".repeat(24)

    @Test
    fun a_hidden_channel_survives_a_new_store_on_the_same_prefs() {
        val prefs = FakeHidePrefs()
        ChannelHideStore(prefs).setHidden(a, true)
        ChannelHideStore(prefs).setHidden(b, true)
        assertEquals(setOf(a, b), ChannelHideStore(prefs).hidden())
    }

    @Test
    fun showing_every_channel_again_leaves_no_key() {
        val prefs = FakeHidePrefs()
        val store = ChannelHideStore(prefs)
        store.setHidden(a, true)
        store.setHidden(a, false)
        assertTrue(store.hidden().isEmpty())
        assertNull(prefs.map["channels.hidden"])
    }
}
