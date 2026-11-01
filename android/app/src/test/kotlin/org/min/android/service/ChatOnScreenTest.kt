// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-515 (6): a chat left open while Min is in the background is not on
 * screen. A message arriving then used to count as read in the chat list
 * while the store kept it unread and no read mark went.
 */
@RunWith(RobolectricTestRunner::class)
class ChatOnScreenTest {

    private class MemoryPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
    }

    private val peer = "ab".repeat(16)
    private val app = RuntimeEnvironment.getApplication() as MinApp
    private val signals = PeerSignals(
        app, CoroutineScope(Dispatchers.Unconfined), MutableStateFlow(NodeUiState()), ContactStore(MemoryPrefs()),
    )

    @Test
    fun a_chat_left_in_the_background_does_not_read_on_arrival() {
        // The chat screen is composed (what `onChatOpened` records) and resumed.
        signals.activeChatPeer = peer
        signals.onChatVisible(peer)
        assertTrue("control: on screen, a message is read as it arrives", signals.readsOnArrival(peer))

        // Min goes to the background with the chat still open.
        signals.onChatHidden(peer)
        assertFalse("a message into a chat nobody sees counted as read", signals.readsOnArrival(peer))
    }
}
