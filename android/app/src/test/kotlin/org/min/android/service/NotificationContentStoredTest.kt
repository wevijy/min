// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-674 (decision 2, answer 3 of the agreed page): a notification shows
 * the sender's name or nothing, never the text. Someone who had chosen
 * "Name and text" keeps the name: the stored value reads as [NotificationContent.NAME],
 * the key and its stored string stay as they are.
 */
class NotificationContentStoredTest {

    @Test
    fun name_and_text_reads_as_name() {
        assertEquals(NotificationContent.NAME, NotificationContent.fromStored("NAME_AND_TEXT"))
    }

    @Test
    fun the_two_variants_read_as_themselves_and_the_rest_as_nothing() {
        assertEquals(NotificationContent.NAME, NotificationContent.fromStored("NAME"))
        assertEquals(NotificationContent.NOTHING, NotificationContent.fromStored("NOTHING"))
        assertEquals("never chosen: the default", NotificationContent.NOTHING, NotificationContent.fromStored(null))
        assertEquals("unknown: the default", NotificationContent.NOTHING, NotificationContent.fromStored("NAME_AND_PHOTO"))
    }

    @Test
    fun two_variants_are_left() {
        assertEquals(listOf(NotificationContent.NOTHING, NotificationContent.NAME), NotificationContent.entries.toList())
    }
}
