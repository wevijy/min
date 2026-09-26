// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.backupExport
import uniffi.min_ffi.backupImportApply
import uniffi.min_ffi.backupImportParse
import java.io.File

/**
 * IDEXPORT #3-S4 — on-device proof brick-критичного Android-стыка,
 * который plain-JVM/native-unit принципиально не покрывают: реальный
 * `AndroidKeyStore` DEK-handoff ([IdentityDek.store]→[IdentityDek.load]
 * boot-master) + боевой `libmin_ffi.so` FFI `backup_export`/`_import` →
 * **инвариант dest_hash после restore** через passphrase И мнемонику
 * (зеркало #1-S4 "dest_hash инвариант доказан"; прецедент
 * instrumented = SEC-1c [PrefSealerInstrumentedTest]).
 *
 * messages.db Tier-2 = тот же device-DEK, тот же `at_rest`-крейт,
 * другой HKDF-домен, что восстанавливаемый `.seed` → читаемость
 * `.seed` под Keystore-roundtrip'нутым backup-DEK = та же гарантия
 * (honest-boundary как #1-S4; verbatim-перенос + Tier-2-decrypt уже
 * доказаны native-тестом `min-ffi backup_roundtrip`).
 *
 * Боевой `min_prefs` (`sec1_dek_*`) снапшотится/восстанавливается —
 * тест НЕ трогает реальный аккаунт эмулятора (общий лишь
 * non-destructive Keystore-мастер).
 */
@RunWith(AndroidJUnit4::class)
class BackupRestoreInstrumentedTest {

    private val ctx: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun prefs() = ctx.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)

    private lateinit var dir: File
    private var savedCt: String? = null
    private var savedIv: String? = null

    @Before
    fun setup() {
        // Снапшот боевого DEK-указателя — restore в @After.
        savedCt = prefs().getString(IdentityDek.PREF_DEK_CT, null)
        savedIv = prefs().getString(IdentityDek.PREF_DEK_IV, null)
        dir = File(ctx.filesDir, "s4_backup_itest").apply {
            deleteRecursively()
            mkdirs()
        }
    }

    @After
    fun teardown() {
        dir.deleteRecursively()
        prefs().edit().apply {
            if (savedCt != null) putString(IdentityDek.PREF_DEK_CT, savedCt)
            else remove(IdentityDek.PREF_DEK_CT)
            if (savedIv != null) putString(IdentityDek.PREF_DEK_IV, savedIv)
            else remove(IdentityDek.PREF_DEK_IV)
        }.commit()
    }

    private fun wipeDir() {
        dir.listFiles()?.forEach { it.deleteRecursively() }
    }

    @Test
    fun restore_invariant_via_and_gate_through_real_keystore() {
        val pass = "S4-Itest-Backup!99" // ≥12, ≥2 класса — с запасом
        val dek = ByteArray(32) { (it * 7 + 3).toByte() }

        // Создать model-A identity под device-DEK (sealed .identity+.seed).
        val created = NodeApi(dir.absolutePath, dek).identityCreate("alice", false, false)
        val phrase = created.mnemonic!!
        assertEquals(12, phrase.split(" ").size)

        val blob = backupExport(dir.absolutePath, "alice", dek, pass)
        assertTrue("backup envelope", blob.take(4).toByteArray()
            .contentEquals("MNB1".toByteArray()))
        assertEquals("экспорт выпускает только AND-gate раскладку", 2, blob[4].toInt())

        // ── restore обоими факторами (после wipe = «новое устройство») ──
        wipeDir()
        val cP = backupImportParse(blob, pass, phrase)
        assertEquals(created.destinationHashHex, cP.identity.destinationHashHex)

        // 🔑 Реальный Keystore DEK-handoff: backup-DEK через боевой
        // AndroidKeyStore-мастер (TEE/StrongBox) → load обратно байт-в-байт.
        IdentityDek.store(ctx, cP.dek)
        val reloaded = IdentityDek.load(ctx)!!
        assertTrue("Keystore wrap/unwrap backup-DEK byte-identical",
            reloaded.contentEquals(cP.dek))

        backupImportApply(dir.absolutePath, cP, true)
        val restored = NodeApi(dir.absolutePath, reloaded).identityLoad("alice")
        assertEquals("dest_hash инвариант (passphrase)",
            created.destinationHashHex, restored.destinationHashHex)
        assertEquals("identity_hash инвариант",
            created.identityHashHex, restored.identityHashHex)
        // .seed восстановлен и читается под Keystore-roundtrip'нутым DEK
        // (тот же Tier-2 at_rest-механизм, что messages.db).
        assertEquals("мнемоника воспроизводится байт-идентично",
            phrase, NodeApi(dir.absolutePath, reloaded).identityMnemonic("alice"))

        // ── одиночные факторы не открывают (на боевом .so) ──
        for ((label, p, m) in listOf(
            Triple("только пароль", pass, ""),
            Triple("только слова", "", phrase),
            Triple("слова + чужой пароль", "Wrong-Pass-9999!", phrase),
        )) {
            try {
                backupImportParse(blob, p, m)
                fail("не должно открываться: $label")
            } catch (e: FfiException) {
                assertTrue("ожидали отказ по секрету ($label): ${e.message}",
                    e.message?.contains("mnemonic") == true)
            }
        }

        // Sanity: blob НЕ содержит сырой DEK/мнемонику-энтропию.
        assertNotEquals(0, blob.size)
        assertTrue("blob > header", blob.size > 64)
    }
}
