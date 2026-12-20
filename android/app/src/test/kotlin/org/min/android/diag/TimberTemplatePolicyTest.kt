// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-361: [DiagTree] keeps a Timber template and hides its string
 * arguments, but a Kotlin string template (`"… $name"`) is filled before
 * Timber sees it and reaches the journal as text, through the Rust scrub
 * only. Every such call at a level the journal takes (`i`, `w`, `e`, `wtf`)
 * is named here, so a new one is read before it ships.
 *
 * Instrument: [MainSourceTree] (a text parser). The verdict carries the
 * count of calls read, checked against an independent count.
 */
class TimberTemplatePolicyTest {

    /** Calls whose message is a string template, by file. */
    private val known = mapOf(
        // TASK-464: `ev.command.javaClass.simpleName`, a UniFFI class name
        // (code, kept from R8 by the `uniffi.**` rule). TASK-528: the group
        // history's `gid.take(8)` became an argument.
        "service/NodeViewModel.kt" to 1,
        // TASK-821 K4: `BuildConfig.VERSION_NAME`, `VERSION_CODE` and the
        // git hash, build constants; the hash goes with a `g` so the scrub
        // keeps it.
        "diag/StandLines.kt" to 1,
    )

    private val head = Regex("""\bTimber\.(i|w|e|wtf)\(""")
    private val template = Regex(""""[^"\n]*\$[{A-Za-z_][^"\n]*"""")

    @Test
    fun every_string_template_in_a_journal_level_call_is_known() {
        var calls = 0
        var independent = 0
        val found = sortedMapOf<String, Int>()
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            independent += listOf("Timber.i(", "Timber.w(", "Timber.e(", "Timber.wtf(")
                .sumOf { MainSourceTree.countOf(mask, it) }
            for (m in head.findAll(mask)) {
                calls++
                val close = MainSourceTree.matching(mask, m.range.last)
                assertTrue("unbalanced call at ${MainSourceTree.relative(file)}", close > 0)
                if (template.containsMatchIn(text.substring(m.range.last, close))) {
                    found.merge(MainSourceTree.relative(file), 1, Int::plus)
                }
            }
        }
        assertEquals("the parser read every call", independent, calls)
        assertTrue("calls read: $calls", calls > 100)
        assertEquals("string templates in Timber calls changed", known.toSortedMap(), found)
    }
}
