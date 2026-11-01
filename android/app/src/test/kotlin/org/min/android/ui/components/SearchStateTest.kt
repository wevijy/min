// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RuntimeEnvironment
import org.robolectric.RobolectricTestRunner

/**
 * TASK-190: during the debounce and the query the search screens already
 * said "nothing found". A search is pending until the current query has run.
 */
@RunWith(RobolectricTestRunner::class)
class SearchStateTest {

    @get:Rule
    val compose = createComposeRule()

    private var query by mutableStateOf("")
    private lateinit var state: SearchState<String>
    private val runs = mutableListOf<String>()
    private var seen: String? = null

    /** A one-page search that finds [found]. */
    private fun show(found: List<String>) = showPages { PagedHits(found) }

    /** A search that answers each cursor (`null` = first page) with [page]. */
    private fun showPages(page: (String?) -> PagedHits<String, String>) {
        compose.mainClock.autoAdvance = false
        compose.setContent {
            seen = query.trim()
            state = rememberSearch(query) { q, cursor: String? -> runs += q; page(cursor) }
        }
        compose.mainClock.advanceTimeByFrame()
    }

    private fun type(text: String) {
        compose.runOnUiThread {
            query = text
            Snapshot.sendApplyNotifications()
        }
        compose.mainClock.advanceTimeByFrame()
        assertEquals("premise: the screen recomposed with the query", text.trim(), seen)
    }

    @Test
    fun empty_result_is_not_claimed_before_the_search_ran() {
        show(found = emptyList())
        type("garden")
        assertTrue("typed, not searched yet: must be pending", state.pending)
        assertEquals(emptyList<String>(), runs)
        compose.mainClock.advanceTimeBy(SEARCH_DEBOUNCE_MS + 100)
        assertEquals(listOf("garden"), runs)
        assertFalse("searched: nothing found is now true", state.pending)
        assertTrue(state.hits.isEmpty())
    }

    @Test
    fun hits_arrive_for_the_current_query() {
        show(found = listOf("hit"))
        type("garden")
        compose.mainClock.advanceTimeBy(SEARCH_DEBOUNCE_MS + 100)
        assertEquals(listOf("hit"), state.hits)
        assertFalse(state.pending)
    }

    @Test
    fun a_blank_query_is_not_pending() {
        show(found = listOf("hit"))
        type("  ")
        compose.mainClock.advanceTimeByFrame()
        assertFalse(state.pending)
        assertTrue(state.hits.isEmpty())
        assertEquals(emptyList<String>(), runs)
    }

    /**
     * The store searched only the newest page: the screen says so, and
     * "search further" adds the next page's hits; after the last page the
     * line goes away.
     */
    @Test
    fun search_further_appends_the_next_page_and_the_line_goes_away() {
        showPages { cursor ->
            when (cursor) {
                null -> PagedHits(listOf("new"), scanned = 5000, next = "c1")
                "c1" -> PagedHits(listOf("old"), scanned = 7, next = null)
                else -> error("unexpected cursor $cursor")
            }
        }
        type("garden")
        compose.mainClock.advanceTimeBy(SEARCH_DEBOUNCE_MS + 100)
        assertEquals(listOf("new"), state.hits)
        assertTrue("older messages left unsearched: the line is shown", state.truncated)
        assertEquals(5000, state.scanned)

        compose.runOnUiThread { state.loadMore() }
        compose.mainClock.advanceTimeByFrame()
        assertEquals(listOf("new", "old"), state.hits)
        assertFalse("everything searched: the line is gone", state.truncated)
        assertEquals(5007, state.scanned)
        assertEquals(listOf("garden", "garden"), runs)
    }

    /**
     * TASK-518 (5): a search that threw said "Nothing found" (the class of
     * TASK-303 on the app's side). A failed page is carried to the screen,
     * which says the search failed.
     */
    @Test
    fun a_failed_search_reaches_the_screen() {
        showPages { PagedHits(failed = true) }
        type("garden")
        compose.mainClock.advanceTimeBy(SEARCH_DEBOUNCE_MS + 100)
        assertFalse(state.pending)
        assertTrue("the failure reaches the screen", state.failed)
    }

    @Test
    fun a_failed_search_is_not_nothing_found() {
        val failed = SearchState<String>(hits = emptyList(), pending = false, failed = true)
        compose.setContent { MinTheme(useDarkTheme = false) { NoSearchResults(failed) } }
        val ctx = RuntimeEnvironment.getApplication()
        compose.onNodeWithText(ctx.getString(R.string.search_failed)).assertIsDisplayed()
        compose.onNodeWithText(ctx.getString(R.string.search_no_results)).assertDoesNotExist()
    }
}
