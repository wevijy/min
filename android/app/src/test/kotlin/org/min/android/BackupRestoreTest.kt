// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * IDEXPORT #3-S3 — пин brick-критичного prefs-контракта [BackupRestore]
 * (advisor-чекпоинт: именно ради этого набора ключей и порядка). Каждый
 * переход = РОВНО ОДИН atomic write; точный key-set зафиксирован, чтобы
 * регрессия (забытый ключ → brick / висящий recovery-blob от старого
 * DEK) падала тестом, а не on-device. Зеркало [RecoverySessionTest].
 */
class BackupRestoreTest {

    private class FakeStore : LockStore {
        val strings = mutableMapOf<String, String?>()
        val bools = mutableMapOf<String, Boolean>()
        val ints = mutableMapOf<String, Int>()
        var writes = 0
        var lastStrings: Map<String, String?> = emptyMap()
        var lastBools: Map<String, Boolean> = emptyMap()
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = ints[key] ?: 0
        override fun write(
            strings: Map<String, String?>,
            bools: Map<String, Boolean>,
            ints: Map<String, Int>,
        ) {
            writes++
            lastStrings = strings
            lastBools = bools
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            bools.forEach { (k, v) -> this.bools[k] = v }
            ints.forEach { (k, v) -> this.ints[k] = v }
        }
    }

    @Test
    fun clearForRestore_is_one_atomic_write_with_exact_keyset() {
        val s = FakeStore()
        // Предзаполнить «старым аккаунтом» — clear обязан всё снять.
        s.strings[MinApp.KEY_ACTIVE_ID] = "old"
        s.strings[RecoverySession.KEY_RECOVERY_BLOB] = "oldblob"
        s.bools[MinApp.KEY_ONBOARDED] = true
        s.bools[RecoverySession.KEY_RECOVERY_SET] = true

        BackupRestore.clearForRestore(s)

        assertEquals("ровно один atomic commit", 1, s.writes)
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
        // Эффект: указатели/recovery сняты (старый blob от старого DEK
        // ушёл — иначе unwrap в мусор).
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
        assertEquals("abc", BackupRestore.fingerprint("abc")) // короче 12 → as-is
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
        assertTrue("неотносящиеся файлы целы", File(dir, "config.toml").exists())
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

        // Из боевого каталога аккаунт ушёл — как и раньше.
        assertFalse(File(dir, "alice.identity").exists())
        assertFalse(File(dir, "alice.seed").exists())
        assertFalse(File(dir, "alice").exists())
        assertTrue("посторонний файл не трогаем", File(dir, "config.toml").exists())
        // …но не в никуда: три записи лежат в staging.
        assertEquals("перенесено записей", 3, point.staged)
        assertEquals("перенос не удался для", emptyList<String>(), point.failed)
        assertEquals("id-alice", File(point.staging, "alice.identity").readText())
        assertEquals("db-alice", File(point.staging, "alice/messages.db").readText())
        // B′ по-прежнему до B: указатели сняты.
        assertEquals(null, store.string(MinApp.KEY_ACTIVE_ID))
        assertFalse(store.bool(MinApp.KEY_ONBOARDED))
        dir.deleteRecursively()
    }

    @Test
    fun rollback_puts_the_old_account_and_its_pointers_back() {
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)
        // Полу-записанный новый аккаунт: `backupImportApply` успел положить
        // db и seed и упал до identity.
        File(dir, "bob.seed").writeText("seed-bob")
        File(dir, "alice").apply { mkdirs() }.let { File(it, "messages.db").writeText("db-bob") }

        assertTrue("откат обязан быть полным", BackupRestore.rollbackRestore(dir, store, point))

        assertEquals("id-alice", File(dir, "alice.identity").readText())
        assertEquals("seed-alice", File(dir, "alice.seed").readText())
        assertEquals(
            "полу-записанный чужой store обязан уступить прежнему",
            "db-alice",
            File(dir, "alice/messages.db").readText(),
        )
        assertEquals("alice", store.string(MinApp.KEY_ACTIVE_ID))
        assertEquals("blob-alice", store.string(RecoverySession.KEY_RECOVERY_BLOB))
        assertTrue(store.bool(MinApp.KEY_ONBOARDED))
        assertTrue(store.bool(RecoverySession.KEY_RECOVERY_SET))
        assertTrue(store.bool(RecoverySession.KEY_REQUIRES_PASSPHRASE))
        assertFalse("staging обязан исчезнуть после полного отката", point.staging.exists())
        dir.deleteRecursively()
    }

    @Test
    fun rollback_is_one_atomic_write_of_the_same_keyset_clear_took() {
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)
        val writesAfterStaging = store.writes

        BackupRestore.rollbackRestore(dir, store, point)

        assertEquals("откат указателей — ровно один commit", writesAfterStaging + 1, store.writes)
        assertEquals(
            "ключи отката обязаны совпадать с ключами clearForRestore",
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
        assertEquals("боевой каталог не должен нести следов", 1, dir.listFiles()!!.size)
        dir.deleteRecursively()
    }

    @Test
    fun the_leftovers_of_an_interrupted_attempt_do_not_become_the_next_rollback() {
        // Процесс убили между staging и apply: staging пережил, точка отката —
        // нет. Следующая попытка обязана начать со своей, а не подсунуть
        // пользователю чужой аккаунт из прошлого захода.
        val (dir, store) = sceneWithAccount()
        val stale = File(dir, BackupRestore.STAGING_DIR_NAME).apply { mkdirs() }
        File(stale, "mallory.identity").writeText("id-mallory")

        val point = BackupRestore.stageForRestore(dir, store)

        assertFalse(File(point.staging, "mallory.identity").exists())
        assertEquals(3, point.staged)
        BackupRestore.rollbackRestore(dir, store, point)
        assertFalse("чужой identity не имеет права воскреснуть", File(dir, "mallory.identity").exists())
        dir.deleteRecursively()
    }

    @Test
    fun staging_never_swallows_its_own_directory() {
        // Счётчик рассмотренного: перечень записей аккаунта не должен
        // включать сам staging — иначе второй заход унёс бы его в себя.
        val (dir, store) = sceneWithAccount()
        val point = BackupRestore.stageForRestore(dir, store)
        val again = BackupRestore.stageForRestore(dir, store)
        assertEquals("во втором заходе уносить уже нечего", 0, again.staged)
        assertEquals(point.staging.absolutePath, again.staging.absolutePath)
        dir.deleteRecursively()
    }
}
