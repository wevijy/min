// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-631: the blocked set the UI starts with. It came from the history
 * alone, so a contact blocked before it ever wrote fell out of «Blocked» at
 * the next start — nothing could unblock it — and came back to «Contacts»
 * named by its address (emulator, API 35: blocked in the session, gone after
 * a restart, while its `blocked` key stayed in the store).
 */
class BlockedAtLoadTest {

    private val blockedKeys = setOf("aa", "cc")

    @Test
    fun a_blocked_contact_who_never_wrote_is_blocked_at_start() {
        assertEquals(
            setOf("aa", "cc"),
            blockedAtLoad(historyPeers = listOf("aa", "bb"), contacts = listOf("bb", "cc"), isBlocked = blockedKeys::contains),
        )
    }

    @Test
    fun an_unblocked_address_is_not() {
        assertEquals(
            emptySet<String>(),
            blockedAtLoad(historyPeers = listOf("bb"), contacts = listOf("dd"), isBlocked = blockedKeys::contains),
        )
    }
}
