// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-396 AC#4: the static `min://contact` QR carried only an address, no
 * keys, so a contact added from it could not be written to until a path
 * and an announce arrived. It is replaced by the contact card (`IntroQr`
 * frames), which carries the keys. Reading `min://contact` stays — QRs
 * printed by older builds still exist — but nothing may write one.
 *
 * Instrument: a lexer over [MainSourceTree] files; a writer is a string
 * literal that starts with `min://contact` in code, not in a comment. The control half proves
 * the scan sees string literals at all: the bare `min://` literals of
 * `NodeUri` must be found by the same rule.
 */
class ContactQrWritersPolicyTest {

    private fun literalSites(prefix: String): List<String> {
        val sites = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            val raw = file.readText()
            for (start in literalStarts(raw)) {
                if (raw.startsWith(prefix, start)) {
                    sites += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(raw, start)}"
                }
            }
        }
        return sites
    }

    /**
     * Offsets of the first character inside every string literal in code —
     * the same lexing as [MainSourceTree.masked] (comments nest, raw strings,
     * escapes), but it reports where strings begin instead of blanking them.
     */
    private fun literalStarts(text: String): List<Int> {
        val starts = mutableListOf<Int>()
        var i = 0
        val n = text.length
        while (i < n) {
            when {
                text.startsWith("//", i) -> while (i < n && text[i] != '\n') i++
                text.startsWith("/*", i) -> {
                    var depth = 0
                    while (i < n) {
                        if (text.startsWith("/*", i)) {
                            depth++
                            i += 2
                        } else if (text.startsWith("*/", i)) {
                            depth--
                            i += 2
                            if (depth == 0) break
                        } else {
                            i++
                        }
                    }
                }
                text.startsWith("\"\"\"", i) -> {
                    starts += i + 3
                    i += 3
                    while (i < n && !text.startsWith("\"\"\"", i)) i++
                    i += 3
                }
                text[i] == '"' || text[i] == '\'' -> {
                    val quote = text[i]
                    if (quote == '"') starts += i + 1
                    i++
                    while (i < n && text[i] != quote && text[i] != '\n') i += if (text[i] == '\\') 2 else 1
                    i++
                }
                else -> i++
            }
        }
        return starts
    }

    @Test
    fun no_screen_writes_a_min_contact_qr() {
        assertTrue("control: the scan must see the min:// literals of NodeUri", literalSites("min://").isNotEmpty())
        assertEquals(
            "a min://contact QR is written again — show the contact card instead",
            emptyList<String>(),
            literalSites("min://contact"),
        )
    }
}
