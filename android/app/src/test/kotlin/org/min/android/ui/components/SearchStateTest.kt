// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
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

    private fun show(found: List<String>) {
        compose.mainClock.autoAdvance = false
        compose.setContent {
            seen = query.trim()
            state = rememberSearch(query) { q -> runs += q; found }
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
}
