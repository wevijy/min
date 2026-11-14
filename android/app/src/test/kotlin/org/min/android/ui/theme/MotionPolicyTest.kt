// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-605: motion has one owner, `ui/theme/Motion.kt`. A transition built
 * without a spec does not stay still — it pulls the library's own duration:
 * the navigation host's default is a 700 ms fade, `fadeIn()` takes Compose's
 * spring. Both sit outside the 150–300 ms rule and outside [MinMotion].
 *
 * Reads source text with comments and strings masked ([MainSourceTree]).
 * Each rule prints what it examined and carries a live control, so a matcher
 * that sees nothing cannot pass with zero.
 */
class MotionPolicyTest {

    private val themeDir = "ui/theme/"

    /** Builders and one-value animations: the spec goes in the argument list. */
    private val needsToken = Regex(
        """\b(fadeIn|fadeOut|expandVertically|shrinkVertically|expandHorizontally|shrinkHorizontally|""" +
            """expandIn|shrinkOut|slideInVertically|slideOutVertically|slideInHorizontally|""" +
            """slideOutHorizontally|scaleIn|scaleOut|animateContentSize|animateItem|""" +
            """animate\w+AsState)\s*\(""",
    )

    /** Containers: the named slot that would otherwise fall back to a default. */
    private val needsSlot = mapOf(
        "AnimatedVisibility" to listOf("enter", "exit"),
        "AnimatedContent" to listOf("transitionSpec"),
        "Crossfade" to listOf("animationSpec"),
    )

    @Test
    fun motion_specs_come_from_the_theme() {
        var files = 0
        var calls = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val rel = MainSourceTree.relative(file)
            if (rel.startsWith(themeDir)) continue
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            calls += offendersIn(mask) { at, what -> offenders += "$rel:${MainSourceTree.lineAt(text, at)} $what" }
        }
        println("MotionPolicyTest: $files files, $calls animation calls outside $themeDir")

        // Live controls: each banned form is seen, each allowed form passes.
        val banned = listOf(
            "fadeIn()",
            "animateFloatAsState(1f)",
            "Modifier.animateContentSize()",
            "AnimatedVisibility(shown) { }",
            "AnimatedContent(state) { }",
            "Crossfade(state) { }",
        )
        banned.forEach { sample -> assertTrue("the matcher is blind to `$sample`", hasOffence(sample)) }
        val allowed = listOf(
            "fadeIn(MinMotion.state())",
            "AnimatedVisibility(shown, enter = e, exit = x) { }",
            "AnimatedContent(state, transitionSpec = { MinMotion.swap() }) { }",
        )
        allowed.forEach { sample -> assertTrue("the matcher flags allowed `$sample`", !hasOffence(sample)) }

        assertTrue("the walk read too few files ($files)", files >= MIN_FILES)
        assertTrue("the walk saw too few animation calls ($calls) — the matcher is blind", calls >= MIN_CALLS)
        assertEquals("motion without a MinMotion spec outside $themeDir (of $files files)", emptyList<String>(), offenders)
    }

    /**
     * The navigation host spells all four transitions; the library default is a
     * 700 ms fade (`DefaultNavTransitions` in navigation-compose 2.10.2).
     */
    @Test
    fun nav_host_sets_its_own_transitions() {
        val slots = listOf("enterTransition", "exitTransition", "popEnterTransition", "popExitTransition")
        val call = Regex("""\bNavHost\s*\(""")
        var hosts = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in call.findAll(mask)) {
                hosts++
                val args = argsOf(mask, m.range.last)
                val missing = slots.filterNot { Regex("""\b$it\s*=""").containsMatchIn(args) }
                if (missing.isNotEmpty()) {
                    offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)} misses $missing"
                }
            }
        }
        assertTrue("no NavHost found — the walk is blind", hosts >= 1)
        assertEquals("NavHost without its own transitions", emptyList<String>(), offenders)
    }

    private fun hasOffence(sample: String): Boolean {
        var found = false
        offendersIn(sample) { _, _ -> found = true }
        return found
    }

    /** Reports each offending call in [mask]; returns how many animation calls it examined. */
    private fun offendersIn(mask: String, report: (Int, String) -> Unit): Int {
        var calls = 0
        for (m in needsToken.findAll(mask)) {
            if (isDeclaration(mask, m.range.first)) continue
            calls++
            val args = argsOf(mask, m.range.last)
            if (!args.contains("MinMotion")) report(m.range.first, "${m.groupValues[1]} without a MinMotion spec")
        }
        for ((name, slots) in needsSlot) {
            for (m in Regex("""\b$name\s*\(""").findAll(mask)) {
                if (isDeclaration(mask, m.range.first)) continue
                calls++
                val args = argsOf(mask, m.range.last)
                val missing = slots.filterNot { Regex("""\b$it\s*=""").containsMatchIn(args) }
                if (missing.isNotEmpty()) report(m.range.first, "$name without $missing")
            }
        }
        return calls
    }

    /** `fun fadeIn(` or an import line is not a call. */
    private fun isDeclaration(mask: String, at: Int): Boolean {
        val lineStart = mask.lastIndexOf('\n', at) + 1
        val head = mask.substring(lineStart, at)
        return head.trimStart().startsWith("import ") || head.trimEnd().endsWith("fun")
    }

    /** The argument list of the call whose `(` sits at [open]; an unbalanced call yields the rest of the line. */
    private fun argsOf(mask: String, open: Int): String {
        val close = MainSourceTree.matching(mask, open)
        return if (close < 0) mask.substring(open) else mask.substring(open, close + 1)
    }

    private companion object {
        /** The tree holds well over this many sources; fewer means the walk broke. */
        const val MIN_FILES = 100

        /** Calls seen on 2026-11-14 before TASK-605; fewer means the matcher lost a form. */
        const val MIN_CALLS = 7
    }
}
