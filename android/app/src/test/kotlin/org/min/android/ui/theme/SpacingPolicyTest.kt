// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-606: spacing has one owner, [MinSpacing] — a 4 dp grid plus 2 dp
 * (decision 2026-11-26). Before it, the UI carried twelve values,
 * five of them off the grid, as literals at their calls. A `N.dp` literal
 * in a spacing call (`padding`, `absolutePadding`, `PaddingValues`,
 * `spacedBy`, `Spacer`) outside `ui/theme/` is an offence; `0.dp` is no
 * spacing and passes.
 *
 * Reads source text with comments and strings masked ([MainSourceTree]),
 * prints what it examined and carries live controls, so a matcher that
 * sees nothing cannot pass with zero.
 */
class SpacingPolicyTest {

    private val themeDir = "ui/theme/"
    private val call = Regex("""\b(padding|absolutePadding|PaddingValues|spacedBy|Spacer)\s*\(""")
    private val literal = Regex("""(?<![\w.])(\d+(?:\.\d+)?)\.dp\b""")

    @Test
    fun spacing_comes_from_the_scale() {
        var files = 0
        var calls = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val rel = MainSourceTree.relative(file)
            if (rel.startsWith(themeDir)) continue
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            calls += offences(mask) { at, what -> offenders += "$rel:${MainSourceTree.lineAt(text, at)} $what" }
        }
        println("SpacingPolicyTest: $files files, $calls spacing calls outside $themeDir")

        val banned = listOf(
            "Modifier.padding(16.dp)",
            "Modifier.padding(horizontal = MinSpacing.s16, vertical = 6.dp)",
            "Arrangement.spacedBy(8.dp)",
            "PaddingValues(\n    bottom = 12.dp,\n)",
            "Spacer(Modifier.height(4.dp))",
        )
        banned.forEach { sample -> assertTrue("the matcher is blind to `$sample`", hasOffence(sample)) }
        val allowed = listOf(
            "Modifier.padding(MinSpacing.s16)",
            "Modifier.padding(0.dp)",
            "Modifier.size(24.dp)",
            "Spacer(Modifier.height(MinSpacing.s4))",
        )
        allowed.forEach { sample -> assertTrue("the matcher flags allowed `$sample`", !hasOffence(sample)) }

        assertTrue("the walk read too few files ($files)", files >= MIN_FILES)
        assertTrue("the walk saw too few spacing calls ($calls) — the matcher is blind", calls >= MIN_CALLS)
        assertEquals("spacing literals outside $themeDir (of $files files)", emptyList<String>(), offenders)
    }

    private fun hasOffence(sample: String): Boolean {
        var found = false
        offences(sample) { _, _ -> found = true }
        return found
    }

    /** Reports every spacing literal in [text]; returns how many spacing calls it read. */
    private fun offences(text: String, report: (Int, String) -> Unit): Int {
        var calls = 0
        for (m in call.findAll(text)) {
            calls++
            val start = m.range.last + 1
            var depth = 1
            var i = start
            while (i < text.length && depth > 0) {
                when (text[i]) {
                    '(' -> depth++
                    ')' -> depth--
                }
                i++
            }
            for (lit in literal.findAll(text.substring(start, (i - 1).coerceAtLeast(start)))) {
                if (lit.groupValues[1].toDouble() != 0.0) report(start + lit.range.first, "${m.groupValues[1]}(… ${lit.value} …)")
            }
        }
        return calls
    }

    private companion object {
        const val MIN_FILES = 200
        const val MIN_CALLS = 350
    }
}
