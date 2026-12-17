// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-803 (decided 2026-12-16: square text fields "look like 2010"): every
 * text field takes the rounded shape of the chat's input,
 * [MinShapes.inputField], from one owner.
 *
 * - `OutlinedTextField(` is called only inside `MinTextField`, the shared
 *   form field, which passes the shape; a screen that calls Material's field
 *   directly gets Material's 4 dp corners;
 * - a filled `TextField(` (the chat input, the chat search, the photo
 *   caption) names `shape = MinShapes.inputField` itself;
 * - a bare `BasicTextField(` lives only in the components that draw their
 *   own rounded box around it.
 *
 * Reads source text with comments and strings masked ([MainSourceTree]),
 * prints how many fields it saw, and carries live controls, so a matcher
 * that sees nothing cannot pass with zero.
 */
class TextFieldShapePolicyTest {

    private val owner = "ui/components/MinTextField.kt"

    /** Components that draw their own rounded container around a bare field. */
    private val ownBox = setOf("ui/components/ListKit.kt")

    private val call = Regex("""(?<!\w)(MinTextField|OutlinedTextField|TextField|BasicTextField)\s*\(""")

    @Test
    fun text_fields_use_the_rounded_theme_shape() {
        var files = 0
        val seen = mutableMapOf<String, Int>()
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val rel = MainSourceTree.relative(file)
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            offences(rel, mask) { at, what ->
                offenders += "$rel:${MainSourceTree.lineAt(text, at)} $what"
            }.forEach { (kind, n) -> seen[kind] = (seen[kind] ?: 0) + n }
        }
        println("TextFieldShapePolicyTest: $files files, fields seen $seen")

        // Live controls: the matcher flags what it must and passes what it may.
        assertTrue("blind to a bare outlined field", offenceIn("ui/x/A.kt", "OutlinedTextField(value = v, onValueChange = {})"))
        assertTrue(
            "blind to a fully qualified outlined field",
            offenceIn("ui/x/A.kt", "androidx.compose.material3.OutlinedTextField(value = v, onValueChange = {})"),
        )
        assertTrue("blind to a filled field without the shape", offenceIn("ui/x/A.kt", "TextField(value = v, onValueChange = {})"))
        assertTrue("blind to a stray BasicTextField", offenceIn("ui/x/A.kt", "BasicTextField(value = v, onValueChange = {})"))
        assertTrue(
            "flags a filled field with the shape",
            !offenceIn("ui/x/A.kt", "TextField(\n  value = v,\n  shape = MinShapes.inputField,\n)"),
        )
        assertTrue("flags the owner", !offenceIn(owner, "OutlinedTextField(value = v, shape = MinShapes.inputField)"))
        assertTrue("flags the shared field", !offenceIn("ui/x/A.kt", "MinTextField(value = v, onValueChange = {})"))

        assertTrue("the walk read too few files ($files)", files >= MIN_FILES)
        assertTrue("the walk saw too few fields ($seen) — the matcher is blind", seen.values.sum() >= MIN_FIELDS)
        assertEquals("text fields outside the shared shape (of $files files)", emptyList<String>(), offenders)
    }

    private fun offenceIn(rel: String, sample: String): Boolean {
        var found = false
        offences(rel, sample) { _, _ -> found = true }
        return found
    }

    /** Reports each field call in [mask] that bypasses the shape; returns how many of each kind it read. */
    private fun offences(rel: String, mask: String, report: (Int, String) -> Unit): Map<String, Int> {
        val seen = mutableMapOf<String, Int>()
        for (m in call.findAll(mask)) {
            val kind = m.groupValues[1]
            // `fun MinTextField(` and the like: a declaration, not a call.
            if (Regex("""fun\s+$""").containsMatchIn(mask.substring(maxOf(0, m.range.first - 8), m.range.first))) continue
            seen[kind] = (seen[kind] ?: 0) + 1
            val args = argsAfter(mask, m.range.last + 1)
            when (kind) {
                "OutlinedTextField" -> if (rel != owner) report(m.range.first, "OutlinedTextField outside MinTextField")
                "TextField" -> if (!Regex("""\bshape\s*=\s*MinShapes\.inputField\b""").containsMatchIn(args)) {
                    report(m.range.first, "TextField without shape = MinShapes.inputField")
                }
                "BasicTextField" -> if (rel !in ownBox) report(m.range.first, "BasicTextField outside a rounded component")
                // The shared field: its shape is the owner's.
            }
        }
        return seen
    }

    private fun argsAfter(text: String, start: Int): String {
        var depth = 1
        var i = start
        while (i < text.length && depth > 0) {
            when (text[i]) {
                '(' -> depth++
                ')' -> depth--
            }
            i++
        }
        return text.substring(start, i - 1)
    }

    private companion object {
        const val MIN_FILES = 200
        const val MIN_FIELDS = 20
    }
}
