// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-516: `NodeUiState.error` was written by every action in `service/`
 * and read by three screens only (onboarding, "Nearby" filtered to the
 * transport errors, "Network"). A failure started from a chat, the chat
 * list or a group screen was never shown: TASK-274's `CommandRefused`,
 * TASK-417's failed delete, TASK-492's "the chat is hidden, but its history
 * was not erased" among them.
 *
 * The rule: every writer of the slot in `service/` reaches a screen. Either
 * the error is one a screen shows next to the control that started it — the
 * transport switches of "Nearby" and "Network" (`SET_TRANSPORT_ERRORS`,
 * written by `TransportActions` only, and both screens declare that set
 * with `ShowsErrorsInline`) — or the notice host composed in `MinNavGraph`
 * shows it over whatever screen is open. A new writer that bypasses both,
 * or a writer that is not a string resource the parser can name, is red.
 *
 * Instrument: [MainSourceTree] (parser over the source text). The verdict
 * prints how many writers it read.
 */
class ErrorNoticePolicyTest {

    private val writer = Regex("""\berror\s*=(?!=)\s*([^,)\n]+)""")
    private val stringRes = Regex("""R\.string\.(\w+)""")
    /** TASK-697: `newerAppNotice(e, R.string.x)` is the same shape (`service/Refusals.kt`). */
    private val refusal = Regex("""(?:refusalNotice|newerAppNotice)\(\s*\w+\s*,\s*R\.string\.(\w+)\s*\)""")
    private val refusalParam = Regex("""(?:refusalNotice|newerAppNotice)\(\s*\w+\s*,\s*(\w+)\s*\)""")
    /** TASK-517: `transportErrorText(msg)` names one of two resources (`TransportSwitch.kt`). */
    private val transportText = Regex("""transportErrorText\(\s*\w+\s*\)?""")

    private fun masked(relative: String) = MainSourceTree.masked(MainSourceTree.file(relative).readText())

    /** The names in `SET_TRANSPORT_ERRORS`, read from its declaration. */
    private fun inlineSet(): Set<String> {
        val text = masked("service/TransportActions.kt")
        val decl = Regex("""SET_TRANSPORT_ERRORS\s*=\s*setOf\(([^)]*)\)""").find(text)
        assertTrue("no SET_TRANSPORT_ERRORS declaration — the probe looks at the wrong shape", decl != null)
        return stringRes.findAll(decl!!.groupValues[1]).map { it.groupValues[1] }.toSet()
    }

    @Test
    fun every_error_writer_reaches_a_screen() {
        val inline = inlineSet()
        assertTrue("SET_TRANSPORT_ERRORS read as empty", inline.isNotEmpty())
        val graph = masked("navigation/MinNavGraph.kt")
        val host = Regex("""ErrorNoticeHost\s*\([^)]*\.error\b""").containsMatchIn(graph)
        val screensDeclare = listOf("ui/nearby/NearbyScreen.kt", "ui/settings/NetSettingsScreen.kt")
            .filterNot { masked(it).contains("ShowsErrorsInline(SET_TRANSPORT_ERRORS)") }

        var writers = 0
        val offenders = mutableListOf<String>()
        val serviceFiles = MainSourceTree.files().filter { MainSourceTree.relative(it).startsWith("service") }
        for (file in serviceFiles) {
            val rel = MainSourceTree.relative(file)
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in writer.findAll(mask)) {
                val value = m.groupValues[1].trim()
                if (value == "null") continue
                writers++
                val at = "$rel:${MainSourceTree.lineAt(text, m.range.first)}"
                // `refusalNotice(e, R.string.x)` (TASK-502) and
                // `newerAppNotice(e, R.string.x)` (TASK-697) name their resource
                // as the second argument (the other notice is fixed).
                val name = stringRes.matchEntire(value)?.groupValues?.get(1)
                    ?: refusal.find(mask, m.range.first)?.takeIf { it.range.first == m.groups[1]!!.range.first }
                        ?.groupValues?.get(1)
                    ?: if (transportText.matches(value)) "err_node_connect" else null
                    // TASK-554: a helper that takes the resource as a `@StringRes`
                    // parameter (`launchMemberAction`, `showError`); its callers
                    // name the resource.
                    ?: Regex("""@StringRes\s+${Regex.escape(value)}\s*:\s*Int\b""").find(mask)?.let { "param:$value" }
                    // TASK-697: the same helper passing that parameter through
                    // `newerAppNotice(e, error)`.
                    ?: refusalParam.find(mask, m.range.first)?.takeIf { it.range.first == m.groups[1]!!.range.first }
                        ?.groupValues?.get(1)
                        ?.takeIf { p -> Regex("""@StringRes\s+${Regex.escape(p)}\s*:\s*Int\b""").containsMatchIn(mask) }
                        ?.let { "param:$it" }
                when {
                    name == null -> offenders += "$at writes `$value`, not a string resource"
                    name in inline && rel == "service/TransportActions.kt" && screensDeclare.isEmpty() -> {}
                    host -> {}
                    else -> offenders += "$at $name reaches no screen"
                }
            }
        }
        // Counter of what was read: the review counted 18 writers.
        assertTrue("only $writers error writers found — the pattern lost its shape", writers >= 18)
        assertEquals(
            "an error written in service/ is shown nowhere (read $writers writers)",
            emptyList<String>(),
            offenders,
        )
        assertEquals("screens that show transport errors inline but do not declare them", emptyList<String>(), screensDeclare)
    }
}
