// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-190: a text field without a line limit grows with every line typed
 * or pasted, until it pushes the send button, the dialog buttons or the
 * messages above it off the screen. Every field is either single-line or
 * declares `maxLines`, and scrolls inside itself past that.
 *
 * Reads source text: a `@Composable` argument cannot be observed by running
 * it on the plain JVM. The parsed calls are checked against an independent
 * count of call heads, so a parser that stops early cannot pass with zero.
 */
class FieldHeightPolicyTest {

    private val callHead = Regex("""\b(?:Outlined|Basic|Min)?TextField\s*\(""")

    @Test
    fun every_text_field_has_a_line_limit() {
        var heads = 0
        var parsed = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            heads += Regex("""TextField\s*\(""").findAll(mask).count()
            for (m in callHead.findAll(mask)) {
                val open = m.range.last
                val close = MainSourceTree.matching(mask, open)
                if (close < 0) continue
                parsed++
                val args = mask.substring(open + 1, close)
                if (!args.contains("singleLine = true") && !args.contains("maxLines")) {
                    offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}"
                }
            }
        }
        println("FieldHeightPolicyTest: $parsed text fields")
        assertEquals("parsed calls against call heads", heads, parsed)
        assertTrue("no text fields seen — the matcher looks in the wrong place ($parsed)", parsed >= 15)
        assertEquals("fields that grow without limit (of $parsed)", emptyList<String>(), offenders)
    }
}
