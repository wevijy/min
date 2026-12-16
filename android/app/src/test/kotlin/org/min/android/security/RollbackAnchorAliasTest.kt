// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-782: the rollback anchor's Keystore aliases name the account by its
 * tag, not by its name, and the aliases an earlier build named by the
 * account move over without losing the anchor. The tag's key cannot be
 * moved by a rollback of the app's files, and one that is gone beside its
 * anchors reads as a rollback. The Keystore is a fake by alias and a fake
 * HMAC key, as in [RollbackAnchorTest].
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

    /** The HMAC key that tags names; [secret] `null` when there is none. */
    private class TagKey(var secret: ByteArray? = null) : AnchorTagKey {
        var made = 0
        override fun exists(): Boolean = secret != null
        override fun create() {
            made++
            secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
        }
        override fun mac(data: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret!!, "HmacSHA256")) }.doFinal(data)
    }

    private val tagKey = TagKey().apply { create() }

    private fun tagOf(name: String): String = AnchorTags(tagKey, Aliases(mutableSetOf())).tag(name)

    private fun keys(aliases: Aliases, name: String = NAME) = KeystoreAnchorKeys(name, tagOf(name), aliases)

    private fun move(aliases: Aliases) = KeystoreAnchorKeys.moveNamedAliases(::tagOf, aliases)

    /** A start as the service makes it ([AnchorStart]): the move, then the check, whatever the move did. */
    private fun start(aliases: Aliases, file: File, key: TagKey = tagKey, name: String = NAME): AnchorVerdict =
        runBlocking { AnchorStart(AnchorTags(key, aliases), aliases).check(name, file) }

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

    /**
     * Two starts anchor the file at 2; then the app's files are put back as
     * they were after the first start, and the rollback does [tamper] to
     * [key]. What the next start reads, and how many forgets it made.
     */
    private fun rolledBack(key: TagKey, tamper: () -> Unit): Pair<AnchorVerdict, Int> {
        val set = mutableSetOf<String>()
        val file = File(0)
        assertEquals(AnchorVerdict.UNANCHORED, start(Aliases(set), file, key))
        assertEquals(AnchorVerdict.INTACT, start(Aliases(set), file, key))
        assertEquals("scene: anchored at 2", 2L, file.generation)
        file.generation = 1
        tamper()
        return start(Aliases(set), file, key) to file.forgets
    }

    /**
     * The secret of a tag kept in the app's files (as TASK-773's profile
     * secret) goes back with them; the Keystore key does not. Control: a
     * tag key that the rollback replaced hides the rollback, as the profile
     * secret would have.
     */
    @Test
    fun a_rollback_that_replaced_the_files_secret_is_still_seen() {
        val keystore = TagKey()
        val replacedInFiles = ByteArray(32) { 7 }
        assertEquals(
            "the Keystore key is out of the files' reach",
            AnchorVerdict.ROLLED_BACK to 1,
            rolledBack(keystore) { /* the rollback replaces only what lies in the files */ },
        )
        val inFiles = TagKey()
        assertEquals(
            "control: a tag key in the files, replaced by the rollback, hides it",
            AnchorVerdict.UNANCHORED to 0,
            rolledBack(inFiles) { inFiles.secret = replacedInFiles },
        )
    }

    /** A tag key gone beside its anchors: the anchors cannot be read, and that reads as a rollback. */
    @Test
    fun a_tag_key_gone_beside_its_anchors_reads_as_a_rollback() {
        val key = TagKey()
        val set = mutableSetOf<String>()
        val file = File(0)
        start(Aliases(set), file, key)
        start(Aliases(set), file, key)
        file.generation = 1
        key.secret = null
        assertEquals(AnchorVerdict.ROLLED_BACK, start(Aliases(set), file, key))
        assertEquals(1, file.forgets)
        assertEquals("one new key", 2, key.made)
        assertEquals("the anchor starts over under it", AnchorVerdict.INTACT, start(Aliases(set), file, key))
        assertEquals(1, file.forgets)
    }

    /** Control: a fresh install, no anchors and no key, is never anchored, as before. */
    @Test
    fun a_fresh_install_is_unanchored_as_before() {
        val key = TagKey()
        val set = mutableSetOf<String>()
        val file = File(0)
        assertEquals(AnchorVerdict.UNANCHORED, start(Aliases(set), file, key))
        assertEquals(0, file.forgets)
        assertEquals(1, key.made)
        assertEquals(1L, file.generation)
        assertEquals(1, set.size)
    }

    /** A key gone beside anchors, on a file never anchored: it starts over, nothing is dropped. */
    @Test
    fun a_tag_key_gone_on_a_new_file_starts_over() {
        val key = TagKey()
        val set = mutableSetOf("min_anchor_${"ab".repeat(16)}_4")
        val file = File(0)
        assertEquals(AnchorVerdict.UNANCHORED, start(Aliases(set), file, key))
        assertEquals(0, file.forgets)
        assertEquals(1L, file.generation)
        assertTrue("the account the lost anchor named still owes", "min_rollback_owed_${"ab".repeat(16)}" in set)
    }

    /** Markers of a lost key that must be gone once every account paid. */
    private fun markers(set: Set<String>) = set.filter { it.startsWith("min_rollback_") }

    /** Two accounts anchored at 2 each under [key], on [set]. */
    private fun twoAnchored(key: TagKey, set: MutableSet<String>): Pair<File, File> {
        val a = File(0)
        val b = File(0)
        repeat(2) {
            start(Aliases(set), a, key, NAME)
            start(Aliases(set), b, key, OTHER_NAME)
        }
        assertEquals("scene: both anchored at 2", 2L to 2L, a.generation to b.generation)
        return a to b
    }

    /**
     * The tag key is lost beside the anchors of two accounts: each reads
     * as rolled back at its next start, not only the first to start.
     */
    @Test
    fun every_account_a_lost_key_anchored_reads_as_rolled_back() {
        val key = TagKey()
        val set = mutableSetOf<String>()
        val (a, b) = twoAnchored(key, set)
        key.secret = null
        assertEquals("first account", AnchorVerdict.ROLLED_BACK, start(Aliases(set), a, key, NAME))
        assertEquals("second account", AnchorVerdict.ROLLED_BACK, start(Aliases(set), b, key, OTHER_NAME))
        assertEquals(1 to 1, a.forgets to b.forgets)
        assertEquals(AnchorVerdict.INTACT, start(Aliases(set), a, key, NAME))
        assertEquals(AnchorVerdict.INTACT, start(Aliases(set), b, key, OTHER_NAME))
        assertEquals("every debt paid", emptyList<String>(), markers(set))
        assertEquals("one anchor per account", 2, set.size)
    }

    /** Control: a rename without a lost key is unanchored, as before: nothing is dropped. */
    @Test
    fun a_rename_without_a_lost_key_drops_nothing() {
        val key = TagKey()
        val set = mutableSetOf<String>()
        val (a, _) = twoAnchored(key, set)
        assertEquals(AnchorVerdict.UNANCHORED, start(Aliases(set), a, key, "Alice Renamed"))
        assertEquals(0, a.forgets)
        assertEquals(emptyList<String>(), markers(set))
    }

    /**
     * The first start after the key is lost is cut at every change it makes
     * in the Keystore; the next starts still take both accounts as rolled
     * back. A debt is left over only by the cut between the anchor and the
     * pay: an over-count, never one too few.
     */
    @Test
    fun a_cut_anywhere_in_the_rekey_loses_no_debt() {
        val wholeSet = mutableSetOf<String>()
        val wholeKey = TagKey()
        val (wa, _) = twoAnchored(wholeKey, wholeSet)
        wholeKey.secret = null
        val whole = Aliases(wholeSet)
        start(whole, wa, wholeKey, NAME)
        assertTrue("control: the first start changes the Keystore (${whole.changes})", whole.changes >= 8)
        var cuts = 0
        var overs = 0
        for (cutAt in 0 until whole.changes) {
            val scene = "cut at change $cutAt"
            val key = TagKey()
            val set = mutableSetOf<String>()
            val (a, b) = twoAnchored(key, set)
            key.secret = null
            val cutting = Aliases(set, cutAt = cutAt)
            runCatching { start(cutting, a, key, NAME) }
            if (cutting.cut) cuts++
            start(Aliases(set), a, key, NAME)
            assertTrue("$scene: first account forgets (${a.forgets})", a.forgets in 1..2)
            assertEquals("$scene: second account", AnchorVerdict.ROLLED_BACK, start(Aliases(set), b, key, OTHER_NAME))
            assertEquals("$scene", 1, b.forgets)
            assertEquals("$scene", AnchorVerdict.INTACT, start(Aliases(set), a, key, NAME))
            assertEquals("$scene", AnchorVerdict.INTACT, start(Aliases(set), b, key, OTHER_NAME))
            val left = markers(set)
            assertTrue(
                "$scene: at most one debt over, never a cut rekey: $left",
                left.size <= 1 && left.all { "owed" in it },
            )
            if (left.isNotEmpty()) overs++
        }
        assertEquals("a debt over only for the cut between the anchor and the pay", 1, overs)
        assertEquals("every cut point fired", whole.changes, cuts)
    }

    private companion object {
        const val NAME = "Alice Q"

        /** A name with '_' in it: the generation follows the last one. */
        const val RENAMED = "Old_Name"
        val NAMES = listOf(NAME, RENAMED)
        const val OTHER = "min_sec1c_prefs_master"
        const val OTHER_NAME = "Bob K"
    }
}
