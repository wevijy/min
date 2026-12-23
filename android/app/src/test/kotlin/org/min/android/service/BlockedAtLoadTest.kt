// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore

/**
 * TASK-631: the blocked set the UI starts with. It came from the history
 * alone, so a contact blocked before it ever wrote fell out of «Blocked» at
 * the next start — nothing could unblock it — and came back to «Contacts»
 * named by its address (emulator, API 35: blocked in the session, gone after
 * a restart, while its `blocked` key stayed in the store). TASK-865: the same
 * happened to a request blocked before its first message, which is no contact
 * either, so the set comes from the block marks themselves.
 */
class BlockedAtLoadTest {

    private class Prefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
        override fun keys(): Set<String> = map.keys.toSet()
    }

    @Test
    fun everybody_blocked_is_blocked_at_start_contact_or_not() {
        val prefs = Prefs()
        ContactStore(prefs).run {
            addContact("aa")
            setBlocked("aa", true)
            setBlocked("bb", true) // a request, never a contact
            setMuted("dd", true)
        }
        assertEquals("after a restart", setOf("aa", "bb"), ContactStore(prefs).blocked())
    }

    @Test
    fun an_unblocked_address_is_not() {
        val s = ContactStore(Prefs())
        s.setBlocked("cc", true)
        s.setBlocked("cc", false)
        assertEquals(emptySet<String>(), s.blocked())
    }
}
