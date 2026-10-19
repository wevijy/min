// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.service.NearbyPeer
import org.min.android.ui.chat.ChatPreview
import uniffi.min_ffi.PeerLink

/**
 * TASK-396: the Nearby tab splits the heard peers into contacts ("Message")
 * and "Not in contacts" ("Add"), and the Contacts pane lists the durable
 * contacts with where they are, searchable by name.
 */
class NearbyModelTest {

    private val anna = "a0a0".repeat(12)
    private val misha = "b0b0".repeat(12)
    private val pixel = "c0c0".repeat(12)
    private val vera = "d0d0".repeat(12)
    private val blockedPeer = "e0e0".repeat(12)

    @Test
    fun heard_peers_split_into_contacts_and_strangers() {
        val nearby = listOf(NearbyPeer(pixel, "Pixel 7"), NearbyPeer(misha, "Миша"), NearbyPeer(anna, "Аня"))

        val split = splitNearby(nearby, contacts = setOf(anna, misha, vera))

        assertEquals(listOf("Аня", "Миша"), split.contacts.map { it.name })
        assertEquals(listOf("Pixel 7"), split.strangers.map { it.name })
    }

    @Test
    fun contacts_are_alphabetical_with_presence_and_without_the_blocked() {
        val rows = contactRows(
            contacts = setOf(vera, misha, anna, blockedPeer),
            blocked = setOf(blockedPeer),
            nearby = listOf(NearbyPeer(misha, "Миша", listOf(PeerLink.BLE))),
            chats = listOf(
                ChatPreview(vera, "Вера, работа", "", 1_700_000_000_000L, 0),
                ChatPreview(anna, "Аня", "", 0L, 0),
            ),
            query = "",
        )

        assertEquals(listOf("Аня", "Вера, работа", "Миша"), rows.map { it.name })
        assertEquals(
            listOf(Presence.Away(0L), Presence.Away(1_700_000_000_000L), Presence.Near(listOf(PeerLink.BLE))),
            rows.map { it.presence },
        )
    }

    @Test
    fun a_contact_with_no_row_and_no_announce_shows_its_address_prefix() {
        val rows = contactRows(setOf(vera), emptySet(), emptyList(), emptyList(), query = "")
        assertEquals(listOf(vera.take(8)), rows.map { it.name })
    }

    @Test
    fun search_matches_any_part_of_the_name_ignoring_case() {
        val rows = contactRows(
            contacts = setOf(anna, vera),
            blocked = emptySet(),
            nearby = emptyList(),
            chats = listOf(ChatPreview(anna, "Аня", "", 0L, 0), ChatPreview(vera, "Вера, работа", "", 0L, 0)),
            query = "  РАБ ",
        )
        assertEquals(listOf("Вера, работа"), rows.map { it.name })
    }

    @Test
    fun the_short_id_is_three_groups_of_four() {
        assertEquals("a3f9 1c27 8e40", shortId("a3f91c278e40" + "0".repeat(36)))
    }
}
