// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-782: the rollback anchor's Keystore aliases name the account by its
 * tag, not by its name, and the aliases an earlier build named by the
 * account move over without losing the anchor. The Keystore is a fake by
 * alias, as in [RollbackAnchorTest].
 */
class RollbackAnchorAliasTest {

    /**
     * The Keystore by alias. It stops, as a killed process does, at the
     * [cutAt]-th generate or delete; [dropGenerated] makes a generated key
     * not land.
     */
    private class Aliases(
        val set: MutableSet<String>,
        private val cutAt: Int = Int.MAX_VALUE,
        private val dropGenerated: Boolean = false,
    ) : AnchorAliases {
        var changes = 0
        var cut = false
        private fun change() {
            if (changes++ == cutAt) {
                cut = true
                throw IllegalStateException("cut at change $cutAt")
            }
        }
        override fun list(): List<String> = set.toList()
        override fun contains(alias: String): Boolean = alias in set
        override fun generate(alias: String) {
            change()
            if (!dropGenerated) set += alias
        }
        override fun delete(alias: String) {
            change()
            set -= alias
        }
    }

    private class File(var generation: Long) : AnchorFile {
        var forgets = 0
        override fun generation(): Long = generation
        override fun record(generation: Long) {
            this.generation = generation
        }
        override suspend fun forgetRolledBack() {
            forgets++
        }
    }

    /** Stands in for the HMAC under the phone's secret: one-way, hex. */
    private fun tagOf(name: String): String =
        MessageDigest.getInstance("SHA-256").digest(name.toByteArray()).copyOf(16)
            .joinToString("") { "%02x".format(it) }

    private fun keys(aliases: Aliases, name: String = NAME) = KeystoreAnchorKeys(name, tagOf(name), aliases)

    private fun move(aliases: Aliases) = KeystoreAnchorKeys.moveNamedAliases(::tagOf, aliases)

    /** A start as the service makes it: the move, then the check, which runs whatever the move did. */
    private fun start(aliases: Aliases, file: File): AnchorVerdict {
        runCatching { move(aliases) }
        return runBlocking { RollbackAnchor.check(file, keys(aliases)) }
    }

    /** The detector: aliases that hold an account's name. */
    private fun naming(set: Set<String>) = set.filter { alias -> NAMES.any { it in alias } }.sorted()

    /** An earlier build's Keystore: [NAME] at [generations], an account renamed away, another app key. */
    private fun earlier(vararg generations: Long): MutableSet<String> =
        (generations.map { "min_rollback_anchor_${NAME}_$it" } + "min_rollback_anchor_${RENAMED}_7" + OTHER)
            .toMutableSet()

    @Test
    fun no_alias_names_the_account_after_the_move() {
        val set = earlier(3)
        assertEquals(
            "control: the detector finds the aliases an earlier build named",
            listOf("min_rollback_anchor_${NAME}_3", "min_rollback_anchor_${RENAMED}_7"),
            naming(set),
        )
        val file = File(3)
        assertEquals(AnchorVerdict.INTACT, start(Aliases(set), file))
        assertEquals("aliases naming an account", emptyList<String>(), naming(set))
        assertEquals("the anchor moved on", setOf(4L), keys(Aliases(set)).held())
        assertEquals(4L, file.generation)
        assertTrue("the renamed account's generation moved to its tag", "min_anchor_${tagOf(RENAMED)}_7" in set)
        assertTrue("another key of the app is not touched", OTHER in set)
        assertEquals("nothing else is left", 3, set.size)
    }

    @Test
    fun the_anchor_reads_a_rollback_across_the_move() {
        val set = earlier(5)
        val file = File(2)
        assertEquals(AnchorVerdict.ROLLED_BACK, start(Aliases(set), file))
        assertEquals(1, file.forgets)
        assertEquals(setOf(6L), keys(Aliases(set)).held())
        assertEquals(6L, file.generation)
        assertEquals(emptyList<String>(), naming(set))
    }

    /**
     * A start whose move did not run at all: the check reads the aliases
     * under the name as held, and takes them away with the rest.
     */
    @Test
    fun a_start_without_the_move_reads_the_named_aliases() {
        val set = earlier(4, 5)
        val file = File(2)
        assertEquals(AnchorVerdict.ROLLED_BACK, runBlocking { RollbackAnchor.check(file, keys(Aliases(set))) })
        assertEquals(setOf(6L), keys(Aliases(set)).held())
        assertEquals(
            "only the renamed account's alias, which this account's check does not own",
            listOf("min_rollback_anchor_${RENAMED}_7"),
            naming(set),
        )
    }

    /**
     * The move is cut at every generate or delete it makes. The same start
     * still checks right, the next one finishes the move, and the anchor
     * reads as it would have without the cut.
     */
    @Test
    fun a_cut_anywhere_in_the_move_loses_nothing() {
        val whole = Aliases(earlier(4, 5)).also { move(it) }
        assertEquals("control: two generate+delete pairs per alias", 6, whole.changes)
        for ((fileAt, verdict) in listOf(5L to AnchorVerdict.INTACT, 2L to AnchorVerdict.ROLLED_BACK)) {
            var cuts = 0
            for (cutAt in 0 until whole.changes) {
                val scene = "file at $fileAt, cut at change $cutAt"
                val set = earlier(4, 5)
                val cutting = Aliases(set, cutAt = cutAt)
                runCatching { move(cutting) }
                if (cutting.cut) cuts++
                assertEquals("$scene: held after the cut", setOf(4L, 5L), keys(Aliases(set)).held())
                val file = File(fileAt)
                assertEquals(scene, verdict, runBlocking { RollbackAnchor.check(file, keys(Aliases(set))) })
                assertEquals("$scene: next start", AnchorVerdict.INTACT, start(Aliases(set), file))
                assertEquals("$scene: aliases naming an account", emptyList<String>(), naming(set))
                assertEquals("$scene: held", setOf(7L), keys(Aliases(set)).held())
            }
            assertEquals("every cut point fired", whole.changes, cuts)
        }
    }

    /** An old alias goes only once the new one is in the Keystore. */
    @Test
    fun a_key_the_keystore_did_not_keep_keeps_the_old_alias() {
        val set = earlier(3)
        move(Aliases(set, dropGenerated = true))
        assertEquals(listOf("min_rollback_anchor_${NAME}_3", "min_rollback_anchor_${RENAMED}_7"), naming(set))
        val file = File(3)
        assertThrows(IllegalStateException::class.java) {
            runBlocking { RollbackAnchor.check(file, keys(Aliases(set, dropGenerated = true))) }
        }
        assertEquals("the file stays at a held generation", 3L, file.generation)
        assertEquals(setOf(3L), keys(Aliases(set)).held())
    }

    private companion object {
        const val NAME = "Alice Q"

        /** A name with '_' in it: the generation follows the last one. */
        const val RENAMED = "Old_Name"
        val NAMES = listOf(NAME, RENAMED)
        const val OTHER = "min_sec1c_prefs_master"
    }
}
