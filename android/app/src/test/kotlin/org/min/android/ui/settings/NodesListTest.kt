// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.store.PropagationNodeInfo
import org.min.android.identity.AddressWidth

/**
 * TASK-720 (decision 4, 2026-12-13): "Nodes" is one list. A saved
 * node that names its `id` carries the mail switch itself, so a heard mail
 * node joins the list only when no saved link names it — and the chosen
 * mail node stays in sight even once nothing names it, so it can be
 * switched off.
 */
class NodesListTest {

    private val savedId = "5e".repeat(AddressWidth.BYTES)
    private val heardId = "ab".repeat(AddressWidth.BYTES)
    private val lostId = "cd".repeat(AddressWidth.BYTES)

    private val nodes = listOf(
        "min://node?h=203.0.113.7&p=4242&id=$savedId&n=Kolya",
        "relay.example.org:4242",
    )

    private fun heard(id: String, name: String = "Library node") =
        PropagationNodeInfo(id, name, stampCost = 0, enabled = true, lastSeenMs = 1_000L)

    @Test
    fun mail_nodes_join_the_node_list() {
        // The saved node's own announce does not add a second row for it.
        val shown = mailOnlyNodes(nodes, listOf(heard(savedId.uppercase()), heard(heardId)), chosen = null)
        assertEquals(listOf(heardId), shown.map { it.idHex })
        assertEquals("Library node", shown.single().name)

        // Control: with no saved link naming it, the same announce is a row.
        assertEquals(
            listOf(savedId.uppercase(), heardId),
            mailOnlyNodes(listOf("relay.example.org:4242"), listOf(heard(savedId.uppercase()), heard(heardId)), null).map { it.idHex },
        )

        // The chosen node nothing names any more is still listed, unheard.
        val withLost = mailOnlyNodes(nodes, listOf(heard(heardId)), chosen = lostId)
        assertEquals(listOf(heardId, lostId), withLost.map { it.idHex })
        assertEquals(null, withLost.last().lastSeenMs)

        // A chosen node that is saved or heard is not listed twice.
        assertEquals(listOf(heardId), mailOnlyNodes(nodes, listOf(heard(heardId)), chosen = savedId).map { it.idHex })
        assertEquals(listOf(heardId), mailOnlyNodes(nodes, listOf(heard(heardId)), chosen = heardId.uppercase()).map { it.idHex })
    }
}
