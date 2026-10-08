// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * TASK-177: the decision and the order of steps of [RollbackAnchor]. The
 * Keystore is not available on plain JVM, so both halves are fakes behind
 * the seams the service wires to the real ones.
 */
class RollbackAnchorTest {

    private class Keys(vararg held: Long) : AnchorKeys {
        val held = held.toMutableSet()
        override fun held(): Set<Long> = held.toSet()
        override fun create(generation: Long) {
            held += generation
        }
        override fun delete(generation: Long) {
            held -= generation
        }
    }

    private class File(var generation: Long, val failForget: Boolean = false) : AnchorFile {
        var forgets = 0
        override fun generation(): Long = generation
        override fun record(generation: Long) {
            this.generation = generation
        }
        override suspend fun forgetRolledBack() {
            if (failForget) error("node running")
            forgets++
        }
    }

    private fun check(file: File, keys: Keys) = runBlocking { RollbackAnchor.check(file, keys) }

    @Test
    fun a_new_file_is_anchored_at_one() {
        val file = File(0)
        val keys = Keys()
        assertEquals(AnchorVerdict.UNANCHORED, check(file, keys))
        assertEquals(setOf(1L), keys.held)
        assertEquals(1L, file.generation)
        assertEquals(0, file.forgets)
    }

    @Test
    fun an_intact_file_moves_the_anchor_on() {
        val file = File(3)
        val keys = Keys(3)
        assertEquals(AnchorVerdict.INTACT, check(file, keys))
        assertEquals(setOf(4L), keys.held)
        assertEquals(4L, file.generation)
        assertEquals(0, file.forgets)
    }

    @Test
    fun a_file_behind_the_anchor_is_rolled_back() {
        val file = File(2)
        val keys = Keys(5)
        assertEquals(AnchorVerdict.ROLLED_BACK, check(file, keys))
        assertEquals(1, file.forgets)
        assertEquals("the new anchor is past every old one", setOf(6L), keys.held)
        assertEquals(6L, file.generation)
    }

    /** A crash between creating the next key and dropping the old ones. */
    @Test
    fun keys_left_by_a_crash_do_not_read_as_a_rollback() {
        val file = File(3)
        val keys = Keys(3, 4)
        assertEquals(AnchorVerdict.INTACT, check(file, keys))
        assertEquals(setOf(5L), keys.held)
        assertEquals(5L, file.generation)
    }

    /** A wiped file (logout, new identity) starts over rather than alarms. */
    @Test
    fun a_wiped_file_is_anchored_again() {
        val file = File(0)
        val keys = Keys(5)
        assertEquals(AnchorVerdict.UNANCHORED, check(file, keys))
        assertEquals(0, file.forgets)
        assertEquals(setOf(6L), keys.held)
        assertEquals(6L, file.generation)
    }

    /** States not dropped: the anchor stays put, so the next start tries again. */
    @Test
    fun a_failed_forget_leaves_the_anchor_where_it_was() {
        val file = File(2, failForget = true)
        val keys = Keys(5)
        assertThrows(IllegalStateException::class.java) { check(file, keys) }
        assertEquals(setOf(5L), keys.held)
        assertEquals(2L, file.generation)
    }
}
