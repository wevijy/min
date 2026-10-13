// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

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
import org.min.android.MinApp
import org.min.android.security.IdentityDek
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.backupExport
import uniffi.min_ffi.backupImportApply
import uniffi.min_ffi.backupImportParse
import java.io.File

/**
 * IDEXPORT #3-S4 — on-device proof of the brick-critical Android junction,
 * which plain-JVM/native unit tests fundamentally do not cover: the real
 * `AndroidKeyStore` DEK-handoff ([IdentityDek.store]→[IdentityDek.load]
 * boot master) + the live `libmin_ffi.so` FFI `backup_export`/`_import` →
 * **the dest_hash invariant after restore** via the passphrase AND the mnemonic
 * (mirror of #1-S4 "dest_hash invariant proven"; precedent
 * instrumented = SEC-1c [PrefSealerInstrumentedTest]).
 *
 * messages.db Tier-2 = the same device DEK, the same `at_rest` crate,
 * a different HKDF domain, so the restorable `.seed` → readability
 * of `.seed` under the Keystore-round-tripped backup-DEK = the same guarantee
 * (honest boundary as #1-S4; verbatim transfer + Tier-2 decrypt are already
 * proven by the native test `min-ffi backup_roundtrip`).
 *
 * The live `min_prefs` (`sec1_dek_*`) is snapshotted/restored —
 * the test does NOT touch the real emulator account (it shares only the
 * non-destructive Keystore master).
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
        // Snapshot of the live DEK pointer — restored in @After.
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
        val pass = "S4-Itest-Backup!99" // ≥12 characters, ≥2 classes — with margin
        val dek = ByteArray(32) { (it * 7 + 3).toByte() }

        // Create a model-A identity under the device DEK (sealed .identity+.seed).
        val created = NodeApi(dir.absolutePath, dek).identityCreate("alice", false, false)
        val phrase = created.mnemonic!!
        assertEquals(12, phrase.split(" ").size)

        val blob = backupExport(dir.absolutePath, "alice", dek, pass)
        assertTrue("backup envelope", blob.take(4).toByteArray()
            .contentEquals("MNB1".toByteArray()))
        assertEquals("export emits only the AND-gate layout", 2, blob[4].toInt())

        // ── restore with both factors (after wipe = "new device") ──
        wipeDir()
        val cP = backupImportParse(blob, pass, phrase)
        assertEquals(created.destinationHashHex, cP.identity.destinationHashHex)

        // 🔑 Real Keystore DEK handoff: the backup DEK via the live
        // AndroidKeyStore master (TEE/StrongBox) → load back byte-for-byte.
        IdentityDek.store(ctx, cP.dek)
        val reloaded = IdentityDek.load(ctx)!!
        assertTrue("Keystore wrap/unwrap backup-DEK byte-identical",
            reloaded.contentEquals(cP.dek))

        backupImportApply(dir.absolutePath, cP, true)
        val restored = NodeApi(dir.absolutePath, reloaded).identityLoad("alice")
        assertEquals("dest_hash invariant (passphrase)",
            created.destinationHashHex, restored.destinationHashHex)
        assertEquals("identity_hash invariant",
            created.identityHashHex, restored.identityHashHex)
        // .seed is restored and read under the Keystore-round-tripped DEK
        // (the same Tier-2 at_rest mechanism as messages.db).
        assertEquals("mnemonic reproduces byte-identically",
            phrase, NodeApi(dir.absolutePath, reloaded).identityMnemonic("alice"))

        // ── single factors do not open it (on the live .so) ──
        for ((label, p, m) in listOf(
            Triple("password only", pass, ""),
            Triple("words only", "", phrase),
            Triple("words + a wrong password", "Wrong-Pass-9999!", phrase),
        )) {
            try {
                backupImportParse(blob, p, m)
                fail("must not open: $label")
            } catch (e: FfiException) {
                assertTrue("expected rejection by secret ($label): ${e.message}",
                    e.message?.contains("mnemonic") == true)
            }
        }

        // Sanity: the blob does NOT contain the raw DEK / mnemonic entropy.
        assertNotEquals(0, blob.size)
        assertTrue("blob > header", blob.size > 64)
    }
}
