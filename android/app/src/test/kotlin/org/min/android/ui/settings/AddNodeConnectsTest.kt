// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-608: "Add node" saved the node and dialled nothing; the row read
 * "saved" until a second tap on it connected.
 */
class AddNodeConnectsTest {

    private val first = "relay.example.org:4242"

    @Test
    fun an_added_node_is_saved_and_connected() {
        val saves = mutableListOf<List<String>>()
        val log = mutableListOf<String>()
        val nodes = addNode(
            nodes = listOf(first),
            entry = " node.example.org:4965 ",
            save = {
                saves += it
                log += "save"
            },
            connect = { log += "connect $it" },
        )
        assertEquals(listOf(first, "node.example.org:4965"), nodes)
        assertEquals(listOf(nodes), saves)
        // Saved first: the service resolves the entry it is asked to dial.
        assertEquals(listOf("save", "connect node.example.org:4965"), log)
    }

    /** As a tap on the row: an entry with no endpoint is kept, not dialled. */
    @Test
    fun an_entry_without_an_endpoint_is_saved_only() {
        val dialled = mutableListOf<String>()
        val nodes = addNode(
            nodes = emptyList(),
            entry = "min://node?broken",
            save = {},
            connect = { dialled += it },
        )
        assertEquals(listOf("min://node?broken"), nodes)
        assertEquals(emptyList<String>(), dialled)
    }
}
