// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-213 (AUDIT-3, quality): the sealed view over `MinApp.PREFS` was
 * written out as an anonymous `ContactPrefs` six times (MinApp twice,
 * MinService, NodeViewModel, NfcExchangeViewModel, IdentityScreen). The
 * copies were identical, so a fix to one (say, apply → commit) would have
 * silently skipped the other five. It has one owner now:
 * [sealedContactPrefs] in `PrefSealer.kt`.
 *
 * Instrument: [MainSourceTree]; the verdict names how many files it read.
 */
class SealedPrefsSingleOwnerTest {

    private val inline = Regex("""\bobject\s*:\s*ContactPrefs\b""")

    @Test
    fun the_sealed_prefs_adapter_is_written_once() {
        var files = 0
        val sites = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val text = file.readText()
            for (m in inline.findAll(MainSourceTree.masked(text))) {
                sites += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}"
            }
        }
        assertTrue("read $files files — the tree was not found", files > 50)
        assertEquals(
            "inline ContactPrefs adapters over prefs (read $files files): $sites",
            listOf("security/PrefSealer.kt"),
            sites.map { it.substringBefore(':') },
        )
    }
}
