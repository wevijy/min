// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The store searches one page of the newest messages per call. The screen
 * must say when older ones are left unsearched, and "search further" must
 * add the next page's hits to the ones already shown.
 */
class PagedHitsTest {

    @Test
    fun a_page_that_stopped_short_of_the_end_is_truncated() {
        val first = PagedHits(hits = listOf("new"), scanned = 5000, next = "cursor-1")
        assertTrue("older messages left: the line is shown", first.truncated)
    }

    @Test
    fun the_last_page_hides_the_line() {
        val first = PagedHits(hits = listOf("new"), scanned = 5000, next = "cursor-1")
        val all = first.append(PagedHits(hits = listOf("old"), scanned = 12, next = null))
        assertFalse("nothing left to search: the line goes away", all.truncated)
        assertNull(all.next)
    }

    @Test
    fun the_next_page_appends_its_hits_and_counts() {
        val first = PagedHits(hits = listOf("a", "b"), scanned = 5000, next = "cursor-1")
        val more = first.append(PagedHits(hits = listOf("c"), scanned = 5000, next = "cursor-2"))
        assertEquals(listOf("a", "b", "c"), more.hits)
        assertEquals("N is summed over the pages", 10000, more.scanned)
        assertEquals("the newest page says where to go on", "cursor-2", more.next)
        assertTrue(more.truncated)
    }

    @Test
    fun an_empty_result_is_not_truncated() {
        assertFalse(PagedHits<String, String>().truncated)
    }
}
