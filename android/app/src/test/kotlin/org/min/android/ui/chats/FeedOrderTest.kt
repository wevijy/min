// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Единица 11 цикла `min-v1-e2e`, ЗАМЕР порядка ленты. Три руки на ОДНОЙ
 * сцене из пяти чатов; печать позиций уходит в лог гейта, чтобы числа в
 * отчёте не пересказывались, а читались.
 *
 * Рука «до» — дословно та строка, что стояла в `NodeViewModel`
 * (`sortedByDescending { it.lastActivityMs }`) до единицы 11. Она здесь не
 * для красоты: без неё «стало лучше» неотличимо от «всегда так было».
 */
class FeedOrderTest {

    /** Сцена: пять чатов трёх типов, «Мама» — самый давний. */
    private fun scene(pinnedKeys: Set<String> = emptySet()): List<FeedItem> = listOf(
        FeedItem.Direct("aa11", "Аня", "", 5_000L, 0, FeedItem.directKey("aa11") in pinnedKeys),
        FeedItem.Group("bb22", "Соседи", "", 4_000L, 0, FeedItem.groupKey("bb22") in pinnedKeys),
        FeedItem.Channel("cc33", "Район", "", 3_000L, 0, FeedItem.channelKey("cc33") in pinnedKeys),
        FeedItem.Direct("dd44", "Банк", "", 2_000L, 0, FeedItem.directKey("dd44") in pinnedKeys),
        FeedItem.Direct("ee55", "Мама", "", 1_000L, 0, FeedItem.directKey("ee55") in pinnedKeys),
    )

    /** Рука «до»: строка агрегатора до единицы 11, скопированная дословно. */
    private fun beforeArm(items: List<FeedItem>): List<FeedItem> =
        items.sortedByDescending { it.lastActivityMs }

    private fun positionOf(items: List<FeedItem>, title: String): Int =
        items.indexOfFirst { it.title == title }

    @Test
    fun before_arm_puts_the_oldest_chat_last() {
        val pos = positionOf(beforeArm(scene()), "Мама")
        println("[единица 11] рука=до pos(Мама)=$pos из ${scene().size}")
        assertEquals(4, pos)
    }

    @Test
    fun pinned_chat_floats_to_the_top() {
        val ordered = scene(setOf(FeedItem.directKey("ee55"))).orderedForFeed()
        val pos = positionOf(ordered, "Мама")
        println("[единица 11] рука=после,закреплена pos(Мама)=$pos из ${ordered.size}")
        assertEquals(0, pos)
    }

    @Test
    fun without_pins_order_is_byte_for_byte_the_before_arm() {
        // Контроль: механизм не трогает того, кто им не пользуется.
        val items = scene()
        val ordered = items.orderedForFeed()
        println("[единица 11] рука=после,ничего-не-закреплено pos(Мама)=${positionOf(ordered, "Мама")}")
        assertEquals(beforeArm(items), ordered)
    }

    @Test
    fun unpinned_neighbours_keep_their_activity_order() {
        val ordered = scene(setOf(FeedItem.directKey("ee55"))).orderedForFeed()
        assertEquals(
            listOf("Мама", "Аня", "Соседи", "Район", "Банк"),
            ordered.map { it.title },
        )
    }

    @Test
    fun two_pinned_chats_are_sorted_by_activity_between_themselves() {
        val ordered = scene(
            setOf(FeedItem.directKey("ee55"), FeedItem.directKey("dd44")),
        ).orderedForFeed()
        assertEquals(
            listOf("Банк", "Мама", "Аня", "Соседи", "Район"),
            ordered.map { it.title },
        )
    }

    @Test
    fun pin_works_for_group_and_channel_too() {
        val ordered = scene(setOf(FeedItem.channelKey("cc33"))).orderedForFeed()
        assertEquals("Район", ordered.first().title)
    }
}
