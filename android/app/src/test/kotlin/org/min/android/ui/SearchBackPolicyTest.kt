// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-190: system Back closes an open in-screen search before it leaves the
 * screen. The search bars in the chat and the chat list are plain state, so
 * without a `BackHandler` Back skipped them and closed the whole screen.
 *
 * Reads source text; the number of screens considered is checked against an
 * independent count so a broken matcher cannot pass with zero.
 */
class SearchBackPolicyTest {

    private val searchState = Regex("""\bvar\s+searchOpen\s+by\b""")
    private val handler = Regex("""\bBackHandler\s*\(\s*enabled\s*=\s*searchOpen\s*\)""")

    @Test
    fun every_search_bar_closes_on_back() {
        val offenders = mutableListOf<String>()
        var considered = 0
        var independent = 0
        for (file in MainSourceTree.files()) {
            val mask = MainSourceTree.masked(file.readText())
            independent += MainSourceTree.countOf(mask, "searchOpen by")
            if (!searchState.containsMatchIn(mask)) continue
            considered++
            if (!handler.containsMatchIn(mask)) offenders += MainSourceTree.relative(file)
        }
        println("SearchBackPolicyTest: $considered screens with a search bar")
        assertEquals("matcher and substring count disagree", independent, considered)
        assertTrue("expected the chat and chat-list search bars, saw $considered", considered >= 2)
        assertTrue("Back does not close the search: $offenders", offenders.isEmpty())
    }
}
