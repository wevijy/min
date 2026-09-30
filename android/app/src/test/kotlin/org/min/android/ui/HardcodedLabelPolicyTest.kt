// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-190: TalkBack labels come from `strings.xml`, and an icon-only button
 * has one.
 *
 * Two forms of the class were in the tree: a label typed as a literal
 * (`contentDescription = "QR"` — English on a Russian screen reader) and an
 * `IconButton` whose only content is an `Icon(…, null)` (the attach paperclip
 * was read as "button" with no name).
 *
 * The rule reads source text, not a composition, so it prints what it
 * considered and cross-checks that count with an independent substring count.
 */
class HardcodedLabelPolicyTest {

    private val iconCall = Regex("""\b(?:Icon|Image)\s*\(""")
    private val namedLabel = Regex("""\bcontentDescription\s*=""")
    private val iconButton = Regex("""\bIconButton\s*\(""")

    /** Top-level argument ranges of the call whose `(` is at [open]. */
    private fun args(mask: String, open: Int): List<IntRange> {
        val close = MainSourceTree.matching(mask, open)
        if (close < 0) return emptyList()
        val out = mutableListOf<IntRange>()
        var depth = 0
        var start = open + 1
        for (i in open + 1 until close) {
            when (mask[i]) {
                '(', '{', '[' -> depth++
                ')', '}', ']' -> depth--
                ',' -> if (depth == 0) {
                    out += start until i
                    start = i + 1
                }
            }
        }
        if (mask.substring(start, close).isNotBlank()) out += start until close
        return out
    }

    private fun startsWithLiteral(text: String, range: IntRange): Boolean =
        text.substring(range.first, range.last + 1).trimStart().startsWith("\"")

    @Test
    fun no_label_is_a_string_literal() {
        val offenders = mutableListOf<String>()
        var named = 0
        var positional = 0
        var independent = 0
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            independent += MainSourceTree.countOf(mask, "contentDescription =")
            for (m in namedLabel.findAll(mask)) {
                named++
                if (text.substring(m.range.last + 1).trimStart().startsWith("\"")) {
                    offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}"
                }
            }
            for (m in iconCall.findAll(mask)) {
                val second = args(mask, m.range.last).getOrNull(1) ?: continue
                if (mask.substring(second.first, second.last + 1).contains('=')) continue
                positional++
                if (startsWithLiteral(text, second)) {
                    offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}"
                }
            }
        }
        println("HardcodedLabelPolicy: named=$named positional=$positional offenders=$offenders")
        assertEquals("named-label count disagrees with the independent count", independent, named)
        assertTrue("no labels considered — the instrument is broken", named + positional > 0)
        assertTrue("labels typed as literals: $offenders", offenders.isEmpty())
    }

    @Test
    fun an_icon_only_button_has_a_label() {
        val offenders = mutableListOf<String>()
        var considered = 0
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in iconButton.findAll(mask)) {
                val close = MainSourceTree.matching(mask, m.range.last)
                if (close < 0) continue
                var i = close + 1
                while (i < mask.length && mask[i].isWhitespace()) i++
                if (i >= mask.length || mask[i] != '{') continue
                val bodyEnd = MainSourceTree.matching(mask, i)
                val body = mask.substring(i + 1, bodyEnd)
                val icon = iconCall.find(body) ?: continue
                if (body.contains("Text(")) continue // visible text names the button
                considered++
                val second = args(mask, i + 1 + icon.range.last).getOrNull(1) ?: continue
                if (text.substring(second.first, second.last + 1).trim() == "null") {
                    offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}"
                }
            }
        }
        println("IconButtonLabelPolicy: considered=$considered offenders=$offenders")
        assertTrue("no icon-only buttons considered — the instrument is broken", considered > 0)
        assertTrue("icon-only buttons without a label: $offenders", offenders.isEmpty())
    }
}
