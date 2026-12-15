// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import org.min.android.MinApp
import org.min.android.security.LockStore
import org.min.android.security.PrefsWriteFailed

/**
 * IDEXPORT #3-S3 — a pin of the brick-critical prefs contract of [BackupRestore]
 * (advisor checkpoint: this key set and this order exist for exactly this purpose). Each
 * transition = EXACTLY ONE atomic write; the exact key set is fixed, so that a
 * regression (a forgotten key → brick / a hanging recovery blob from the old
 * DEK) fails a test, not on-device. A mirror of [RecoverySessionTest].
 */
class BackupRestoreTest {

    private class FakeStore : LockStore {
        val strings = mutableMapOf<String, String?>()
        val bools = mutableMapOf<String, Boolean>()
        val ints = mutableMapOf<String, Int>()
        var writes = 0
        var lastStrings: Map<String, String?> = emptyMap()
        var lastBools: Map<String, Boolean> = emptyMap()

        /** TASK-546: the disk refuses every write — nothing lands, `false`. */
        var refuse = false
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = ints[key] ?: 0
        override fun write(
            strings: Map<String, String?>,
            bools: Map<String, Boolean>,
            ints: Map<String, Int>,
        ): Boolean {
            writes++
            if (refuse) return false
            lastStrings = strings
            lastBools = bools
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            bools.forEach { (k, v) -> this.bools[k] = v }
            ints.forEach { (k, v) -> this.ints[k] = v }
            return true
        }
    }

    @Test
    fun clearForRestore_is_one_atomic_write_with_exact_keyset() {
        val s = FakeStore()
        // Pre-fill with the "old account" — clear must remove everything.
        s.strings[MinApp.KEY_ACTIVE_ID] = "old"
        s.strings[RecoverySession.KEY_RECOVERY_BLOB] = "oldblob"
        s.bools[MinApp.KEY_ONBOARDED] = true
        s.bools[RecoverySession.KEY_RECOVERY_SET] = true

        BackupRestore.clearForRestore(s)

        assertEquals("exactly one atomic commit", 1, s.writes)
        assertEquals(
            setOf(MinApp.KEY_ACTIVE_ID, RecoverySession.KEY_RECOVERY_BLOB),
            s.lastStrings.keys,
        )
        assertTrue(s.lastStrings.values.all { it == null }) // remove
        assertEquals(
            mapOf(
                MinApp.KEY_ONBOARDED to false,
                RecoverySession.KEY_RECOVERY_SET to false,
                RecoverySession.KEY_REQUIRES_PASSPHRASE to false,
            ),
            s.lastBools,
        )
        // Effect: the pointers / recovery are cleared (the old blob from the old DEK
        // is gone — otherwise unwrapping it gives garbage).
        assertFalse(s.bool(MinApp.KEY_ONBOARDED))
        assertEquals(null, s.string(RecoverySession.KEY_RECOVERY_BLOB))
    }

    @Test
    fun finalizeRestore_is_one_atomic_write_pointing_at_name() {
        val s = FakeStore()
        BackupRestore.finalizeRestore(s, "alice")
        assertEquals(1, s.writes)
        assertEquals(mapOf(MinApp.KEY_ACTIVE_ID to "alice"), s.lastStrings)
        assertEquals(mapOf(MinApp.KEY_ONBOARDED to true), s.lastBools)
        assertTrue(s.bool(MinApp.KEY_ONBOARDED))
        assertEquals("alice", s.string(MinApp.KEY_ACTIVE_ID))
    }

    /**
     * TASK-569: one account password — the one that opened the copy signs in
     * on the new phone after a logout, written in the same atomic commit.
     */
    @Test
    fun a_restore_keeps_the_backup_password_as_the_account_password() {
        val s = FakeStore()
        BackupRestore.finalizeRestore(s, "alice", accountPassword = "c2VhbGVk")
        assertEquals(1, s.writes)
        assertEquals("c2VhbGVk", s.string(RecoverySession.KEY_RECOVERY_BLOB))
        assertTrue(s.bool(RecoverySession.KEY_RECOVERY_SET))
        assertFalse("signed in, not logged out", s.bool(RecoverySession.KEY_REQUIRES_PASSPHRASE))
        assertEquals("alice", s.string(MinApp.KEY_ACTIVE_ID))
    }

    @Test
    fun hasExistingAccount_truth_table() {
        assertTrue(BackupRestore.hasExistingAccount(true, "alice"))
        assertFalse(BackupRestore.hasExistingAccount(false, "alice"))
        assertFalse(BackupRestore.hasExistingAccount(true, null))
        assertFalse(BackupRestore.hasExistingAccount(false, null))
    }

    @Test
    fun fingerprint_first8_last4_with_short_passthrough() {
        assertEquals("9414b06e…9c4a", BackupRestore.fingerprint("9414b06e0000000000009c4a"))
        assertEquals("abc", BackupRestore.fingerprint("abc")) // shorter than 12 → as-is
    }

    @Test
    fun wipeIdentityFiles_removes_identity_seed_store_keeps_rest() {
        val dir = File.createTempFile("bk-wipe", "").let {
            it.delete(); it.mkdirs(); it
        }
        File(dir, "alice.identity").writeText("id")
        File(dir, "alice.seed").writeText("seed")
        File(dir, "alice").apply { mkdirs() }.let { File(it, "messages.db").writeText("db") }
        File(dir, "config.toml").writeText("cfg")
        File(dir, "keep.txt").writeText("x")

        BackupRestore.wipeIdentityFiles(dir)

        assertFalse(File(dir, "alice.identity").exists())
        assertFalse(File(dir, "alice.seed").exists())
        assertFalse(File(dir, "alice").exists())
        assertTrue("unrelated files intact", File(dir, "config.toml").exists())
        assertTrue(File(dir, "keep.txt").exists())
        dir.deleteRecursively()
    }

    // ── RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK ────────────────────────────

    private fun sceneWithAccount(): Pair<File, FakeStore> {
        val dir = File.createTempFile("bk-stage", "").let { it.delete(); it.mkdirs(); it }
        File(dir, "alice.identity").writeText("id-alice")
        File(dir, "alice.seed").writeText("seed-alice")
        File(dir, "alice").apply { mkdirs() }.let { File(it, "messages.db").writeText("db-alice") }
        File(dir, "config.toml").writeText("cfg")
        val store = FakeStore()
        store.strings[MinApp.KEY_ACTIVE_ID] = "alice"
        store.strings[RecoverySession.KEY_RECOVERY_BLOB] = "blob-alice"
        store.bools[MinApp.KEY_ONBOARDED] = true
        store.bools[RecoverySession.KEY_RECOVERY_SET] = true
        store.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] = true
        return dir to store
    }

    @Test
    fun staging_moves_the_old_account_aside_instead_of_deleting_it() {
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)

        // The account left the live directory — as before.
        assertFalse(File(dir, "alice.identity").exists())
        assertFalse(File(dir, "alice.seed").exists())
        assertFalse(File(dir, "alice").exists())
        assertTrue("do not touch a foreign file", File(dir, "config.toml").exists())
        // …but not into nowhere: three records lie in staging.
        assertEquals("records transferred", 3, point.staged)
        assertEquals("transfer failed for", emptyList<String>(), point.failed)
        assertEquals("id-alice", File(point.staging, "alice.identity").readText())
        assertEquals("db-alice", File(point.staging, "alice/messages.db").readText())
        // B′ is still before B: the pointers are cleared.
        assertEquals(null, store.string(MinApp.KEY_ACTIVE_ID))
        assertFalse(store.bool(MinApp.KEY_ONBOARDED))
        dir.deleteRecursively()
    }

    @Test
    fun rollback_puts_the_old_account_and_its_pointers_back() {
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)
        // A half-written new account: `backupImportApply` managed to put
        // the db and the seed in, and failed before the identity.
        File(dir, "bob.seed").writeText("seed-bob")
        File(dir, "alice").apply { mkdirs() }.let { File(it, "messages.db").writeText("db-bob") }

        assertTrue("rollback must be complete", BackupRestore.rollbackRestore(dir, store, point))

        assertEquals("id-alice", File(dir, "alice.identity").readText())
        assertEquals("seed-alice", File(dir, "alice.seed").readText())
        assertEquals(
            "a half-written foreign store must yield to the previous one",
            "db-alice",
            File(dir, "alice/messages.db").readText(),
        )
        assertEquals("alice", store.string(MinApp.KEY_ACTIVE_ID))
        assertEquals("blob-alice", store.string(RecoverySession.KEY_RECOVERY_BLOB))
        assertTrue(store.bool(MinApp.KEY_ONBOARDED))
        assertTrue(store.bool(RecoverySession.KEY_RECOVERY_SET))
        assertTrue(store.bool(RecoverySession.KEY_REQUIRES_PASSPHRASE))
        assertFalse("staging must disappear after a full rollback", point.staging.exists())
        dir.deleteRecursively()
    }

    @Test
    fun rollback_is_one_atomic_write_of_the_same_keyset_clear_took() {
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)
        val writesAfterStaging = store.writes

        BackupRestore.rollbackRestore(dir, store, point)

        assertEquals("pointer rollback — exactly one commit", writesAfterStaging + 1, store.writes)
        assertEquals(
            "rollback keys must match the clearForRestore keys",
            setOf(MinApp.KEY_ACTIVE_ID, RecoverySession.KEY_RECOVERY_BLOB),
            store.lastStrings.keys,
        )
        assertEquals(
            setOf(
                MinApp.KEY_ONBOARDED,
                RecoverySession.KEY_RECOVERY_SET,
                RecoverySession.KEY_REQUIRES_PASSPHRASE,
            ),
            store.lastBools.keys,
        )
        dir.deleteRecursively()
    }

    @Test
    fun a_successful_restore_leaves_no_staging_behind() {
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)
        BackupRestore.discardRestorePoint(point)
        assertFalse(point.staging.exists())
        assertEquals("the live directory must carry no traces", 1, dir.listFiles()!!.size)
        dir.deleteRecursively()
    }

    @Test
    fun the_leftovers_of_an_interrupted_attempt_do_not_become_the_next_rollback() {
        // The process was killed between staging and apply: the staging survived, the restore point
        // did not. The next attempt must start from its own, and not hand the
        // user a foreign account from the previous session.
        val (dir, store) = sceneWithAccount()
        val stale = File(dir, BackupRestore.STAGING_DIR_NAME).apply { mkdirs() }
        File(stale, "mallory.identity").writeText("id-mallory")

        val point = BackupRestore.stageForRestore(dir, store)

        assertFalse(File(point.staging, "mallory.identity").exists())
        assertEquals(3, point.staged)
        BackupRestore.rollbackRestore(dir, store, point)
        assertFalse("a foreign identity must not get to resurrect", File(dir, "mallory.identity").exists())
        dir.deleteRecursively()
    }

    @Test
    fun staging_never_swallows_its_own_directory() {
        // The count of what was examined: the list of the account's records must not
        // include the staging itself — otherwise a second run would carry it into itself.
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)
        val again = BackupRestore.stageForRestore(dir, store)
        assertEquals("on the second pass there is nothing left to remove", 0, again.staged)
        assertEquals(point.staging.absolutePath, again.staging.absolutePath)
        dir.deleteRecursively()
    }

    /**
     * TASK-546: a pointer write the disk refuses is never reported as done.
     * The clear stops the restore before a file moves; the final pointer
     * throws, so the restore rolls back rather than say "restored"; a
     * rollback whose pointers were refused is no full one.
     */
    @Test
    fun a_refused_restore_write_is_not_reported_as_done() {
        val (dir, store) = sceneWithAccount()
        store.refuse = true
        assertThrows(PrefsWriteFailed::class.java) { BackupRestore.stageForRestore(dir, store) }
        assertTrue("nothing moved", File(dir, "alice.identity").exists())
        assertEquals("alice", store.string(MinApp.KEY_ACTIVE_ID))

        store.refuse = false
        val point = BackupRestore.stageForRestore(dir, store)
        store.refuse = true
        assertThrows(PrefsWriteFailed::class.java) { BackupRestore.finalizeRestore(store, "bob") }
        assertFalse("a refused rollback is no full one", BackupRestore.rollbackRestore(dir, store, point))
        assertEquals("the files came back all the same", "id-alice", File(dir, "alice.identity").readText())
        dir.deleteRecursively()
    }

    /**
     * TASK-699: an account whose node never started has a directory with
     * its key and seed and no store yet. The restore stages it all the
     * same: left in place, the Rust restore would replace it and a rollback
     * could not bring it back.
     */
    @Test
    fun staging_takes_an_account_directory_without_a_store() {
        val (dir, store) = sceneWithAccount()
        File(dir, "bob").apply { mkdirs() }.let {
            File(it, BackupRestore.ACCOUNT_IDENTITY_FILE).writeText("id-bob")
            File(it, "account.seed").writeText("seed-bob")
        }
        File(dir, "crash").apply { mkdirs() }.let { File(it, "log.txt").writeText("not an account") }

        val point = BackupRestore.stageForRestore(dir, store)

        assertEquals("alice's three records and bob's directory", 4, point.staged)
        assertEquals("id-bob", File(point.staging, "bob/${BackupRestore.ACCOUNT_IDENTITY_FILE}").readText())
        assertTrue("a directory of no account stays", File(dir, "crash/log.txt").exists())
        dir.deleteRecursively()
    }

    /**
     * TASK-755: an account is made as its id's directory with its nickname
     * in it, before its key or store. A directory holding only the nickname
     * is an account's, staged like one: left in place under the old device
     * key, nothing could open it after the restore, nor take it away.
     */
    @Test
    fun staging_takes_an_account_directory_with_only_its_nickname() {
        val (dir, store) = sceneWithAccount()
        val id = "0123456789abcdef0123456789abcdef"
        File(dir, id).apply { mkdirs() }.let {
            File(it, BackupRestore.ACCOUNT_NAME_FILE).writeText("sealed nickname")
        }

        val point = BackupRestore.stageForRestore(dir, store)

        assertEquals("alice's three records and the nickname's directory", 4, point.staged)
        assertTrue("staged", File(point.staging, "$id/${BackupRestore.ACCOUNT_NAME_FILE}").isFile)
        assertFalse("not left in place", File(dir, id).exists())
        dir.deleteRecursively()
    }

    /**
     * TASK-699: the DEK brick guard asks whether identity files exist. They
     * are either on the layout before TASK-699 (`<stem>.identity` in
     * `filesDir`) or in the account directory; anything else is no identity.
     */
    @Test
    fun identity_files_are_found_on_either_layout() {
        val dir = File.createTempFile("bk-present", "").let { it.delete(); it.mkdirs(); it }
        File(dir, ".identity_salt").writeText("salt")
        File(dir, "config.toml").writeText("cfg")
        File(dir, "alice").apply { mkdirs() }.let { File(it, "messages.db").writeText("db") }
        File(dir, "crash").apply { mkdirs() }.let { File(it, "x.identity.txt").writeText("log") }
        assertFalse("no identity: salt, config, a store, a log", BackupRestore.identityFilesPresent(dir))

        File(dir, "alice/${BackupRestore.ACCOUNT_IDENTITY_FILE}").writeText("id")
        assertTrue("current layout", BackupRestore.identityFilesPresent(dir))

        File(dir, "alice/${BackupRestore.ACCOUNT_IDENTITY_FILE}").delete()
        File(dir, "9a4568c0ad2af957.identity").writeText("id")
        assertTrue("the layout before TASK-699", BackupRestore.identityFilesPresent(dir))
        dir.deleteRecursively()
    }

    @Test
    fun account_identity_file_matches_the_rust_layout() {
        // The brick guard and the staging look for the file Rust writes; a
        // drift would make the guard blind again. The marker failing to match
        // fails here rather than comparing nothing.
        val rust = File("../../crates/min-ffi/src/identity_files.rs").readText()
        val marker = Regex("""const ACCOUNT_IDENTITY_FILE: &str = "([^"]+)";""")
        val found = marker.find(rust)
        assertTrue("ACCOUNT_IDENTITY_FILE not found in identity_files.rs", found != null)
        assertEquals(found!!.groupValues[1], BackupRestore.ACCOUNT_IDENTITY_FILE)
        val seed = Regex("""const ACCOUNT_SEED_FILE: &str = "([^"]+)";""").find(rust)
        assertTrue("ACCOUNT_SEED_FILE not found in identity_files.rs", seed != null)
        assertEquals(seed!!.groupValues[1], BackupRestore.ACCOUNT_SEED_FILE)
        val nick = Regex("""const ACCOUNT_NAME_FILE: &str = "([^"]+)";""").find(rust)
        assertTrue("ACCOUNT_NAME_FILE not found in identity_files.rs", nick != null)
        assertEquals(nick!!.groupValues[1], BackupRestore.ACCOUNT_NAME_FILE)
    }

    /**
     * TASK-699 review: every state the Rust side can leave an account in after
     * a cut (the layout move from `<stem>.identity` in `filesDir` into
     * `<name>/`, a restore swap) and after an earlier build, put through the
     * restore as `RestoreFlow` runs it: stage, then what the Rust restore
     * leaves (`<name>/` replaced by the new account), then a rollback. Staging
     * leaves no key, seed or database of the old account behind, and the
     * rollback brings back exactly what was there, with nothing of the new
     * account shadowing it. Empty directories and the `*.restoring` files of
     * earlier builds (key material of no account, which the Rust restore
     * removes) are not compared.
     */
    @Test
    fun every_state_a_cut_leaves_is_staged_and_rolled_back_whole() {
        val stem = "9a4568c0ad2af957"
        val id = BackupRestore.ACCOUNT_IDENTITY_FILE
        val oldAccount = mapOf("$id" to "id-old", "${BackupRestore.ACCOUNT_SEED_FILE}" to "seed-old", "messages.db" to "db-old")
        val states: List<Pair<String, Map<String, String?>>> = listOf(
            "old layout, store" to mapOf(
                "$stem.identity" to "id-old", "$stem.seed" to "seed-old", "alice/messages.db" to "db-old",
            ),
            "old layout, no store" to mapOf("$stem.identity" to "id-old", "$stem.seed" to "seed-old"),
            "move cut after the directory" to mapOf(
                "$stem.identity" to "id-old", "$stem.seed" to "seed-old", "alice" to null,
            ),
            "move cut after the seed, store" to mapOf(
                "$stem.identity" to "id-old", "alice/account.seed" to "seed-old", "alice/messages.db" to "db-old",
            ),
            "move cut after the seed, no store" to mapOf(
                "$stem.identity" to "id-old", "alice/account.seed" to "seed-old",
            ),
            "current layout, no store" to mapOf("alice/$id" to "id-old", "alice/account.seed" to "seed-old"),
            "current layout, store" to mapOf(
                "alice/$id" to "id-old", "alice/account.seed" to "seed-old", "alice/messages.db" to "db-old",
                "alice/messages.db-offline-prekeys" to "prekeys-old",
            ),
            "swap cut, old account aside" to
                oldAccount.mapKeys { "$stem.replaced/${it.key}" } + mapOf("$stem.restoring/messages.db" to "db-half"),
            "swap cut, then a start made a store" to
                oldAccount.mapKeys { "$stem.replaced/${it.key}" } + mapOf("alice/messages.db" to "db-fresh"),
            "staged files of an earlier build" to mapOf(
                "$stem.identity" to "id-old", "$stem.seed" to "seed-old", "alice/messages.db" to "db-old",
                "$stem.identity.restoring" to "id-staged", "$stem.seed.restoring" to "seed-staged",
            ),
        )
        val wrong = mutableListOf<String>()
        for ((tag, files) in states) {
            val (dir, store) = sceneWithAccount()
            File(dir, "alice.identity").delete()
            File(dir, "alice.seed").delete()
            File(dir, "alice").deleteRecursively()
            File(dir, ".identity_salt").writeText("salt")
            File(dir, "logs").apply { mkdirs() }.let { File(it, "crash.txt").writeText("log") }
            for ((path, text) in files) {
                val f = File(dir, path)
                if (text == null) f.mkdirs() else f.apply { parentFile.mkdirs() }.writeText(text)
            }
            val before = accountTree(dir)

            val point = BackupRestore.stageForRestore(dir, store)
            val behind = dir.walkTopDown()
                .filter { it.isFile && !it.path.contains(BackupRestore.STAGING_DIR_NAME) }
                .filter { it.readText().endsWith("-old") }
                .map { it.relativeTo(dir).path }
                .toList()
            if (behind.isNotEmpty()) wrong += "$tag: left behind by staging: $behind"

            // The Rust restore: the account directory becomes the new account.
            File(dir, "alice").deleteRecursively()
            File(dir, "alice").mkdirs()
            File(dir, "alice/$id").writeText("id-new")
            File(dir, "alice/account.seed").writeText("seed-new")
            File(dir, "alice/messages.db").writeText("db-new")

            val whole = BackupRestore.rollbackRestore(dir, store, point)
            val after = accountTree(dir)
            if (!whole) wrong += "$tag: rollback reported incomplete"
            if (after != before) wrong += "$tag: before $before, after $after"
            dir.deleteRecursively()
        }
        assertEquals("of ${states.size} states:\n" + wrong.joinToString("\n"), emptyList<String>(), wrong)
    }

    /** Files under [dir] with their text; the `*.restoring` files at its top are skipped. */
    private fun accountTree(dir: File): Map<String, String> =
        dir.walkTopDown()
            .filter { it.isFile && !(it.parentFile == dir && it.name.endsWith(".restoring")) }
            .associate { it.relativeTo(dir).path to it.readText() }
}
