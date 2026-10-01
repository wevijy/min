// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-190: search hits carry no id. The chat list keyed them by peer, time
 * and side, which repeats for two messages of one second (a repeated key
 * crashes LazyColumn); the chat search keyed them by index, which moved
 * every row on each new result.
 */
class SearchKeysTest {

    private data class Hit(val peer: String, val timeMs: Long, val mine: Boolean)

    private fun keys(hits: List<Hit>) = searchKeys(hits) { "${it.peer}:${it.timeMs}:${it.mine}" }

    @Test
    fun hits_with_one_base_key_get_distinct_keys() {
        val twin = Hit("ab", 1_000, mine = true)
        val result = keys(listOf(twin, twin, twin))
        assertEquals(3, result.toSet().size)
        assertEquals(listOf("ab:1000:true", "ab:1000:true#2", "ab:1000:true#3"), result)
    }

    @Test
    fun unique_hits_keep_their_own_key_whatever_comes_before() {
        val later = Hit("cd", 2_000, mine = false)
        val alone = keys(listOf(later))
        val behind = keys(listOf(Hit("ab", 1_000, mine = true), later))
        assertEquals(alone.single(), behind.last())
    }
}
