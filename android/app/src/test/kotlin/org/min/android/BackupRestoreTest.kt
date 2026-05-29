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
}
