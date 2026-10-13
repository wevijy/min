// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-213 (AUDIT-3, LOW): synchronous FFI and Keystore reads on the main
 * thread. The audit named the sites: `ChatScreen` read the peer's PQ
 * binding (a store read through FFI) inside `remember`, re-run on every
 * announce; `NodeViewModel.refreshConfigFallback` and `pqBinding` called
 * FFI on the caller's thread (the main one); `IdentityScreen` asked FFI
 * for the avatar ceiling and `SettingsScreen` unsealed the avatar from
 * sealed prefs (a Keystore call) inside `remember`.
 *
 * `remember { … }` runs during composition, on the main thread; a slow
 * read there is a dropped frame, and the first FFI touch can also build
 * the whole `NodeApi`. The rule: no `remember` body under `ui/` reads
 * through `nodeRepository`, `pqBinding(` or `myAvatarBytes(`, and the two
 * view-model reads leave the caller's thread.
 *
 * Instrument: [MainSourceTree] (parser over the source text, not the
 * compiler). Each verdict prints how many `remember` bodies it read.
 */
class MainThreadFfiPolicyTest {

    private val rememberHead = Regex("""\bremember\s*(\([^)]*\))?\s*\{""")
    private val forbidden = listOf("nodeRepository", "pqBinding(", "myAvatarBytes(")

    @Test
    fun no_remember_body_in_ui_reads_through_ffi_or_the_keystore() {
        var bodies = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files().filter { MainSourceTree.relative(it).startsWith("ui") }) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in rememberHead.findAll(mask)) {
                val open = m.range.last
                val close = MainSourceTree.matching(mask, open)
                if (close < 0) continue
                bodies++
                val body = mask.substring(open, close + 1)
                forbidden.filter { body.contains(it) }.forEach {
                    offenders += "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)} $it"
                }
            }
        }
        // Counter of what was read: the tree has well over a hundred.
        assertTrue("only $bodies remember bodies found — the pattern lost its shape", bodies > 100)
        assertEquals(
            "a remember body reads through FFI or the Keystore on the main thread (read $bodies bodies)",
            emptyList<String>(),
            offenders,
        )
    }

    private fun functionBody(relative: String, signature: Regex): String {
        val mask = MainSourceTree.masked(MainSourceTree.file(relative).readText())
        val head = signature.find(mask)
        assertTrue("no $signature in $relative — instrument looks at the wrong shape", head != null)
        val open = mask.indexOf('{', head!!.range.last)
        val close = MainSourceTree.matching(mask, open)
        assertTrue("unbalanced body of $signature", close > open)
        return mask.substring(head.range.first, close + 1)
    }

    @Test
    fun config_fallback_is_read_off_the_main_thread() {
        val body = functionBody("service/NodeViewModel.kt", Regex("""fun\s+refreshConfigFallback\s*\(\s*\)"""))
        assertTrue(
            "refreshConfigFallback calls FFI on the caller's (main) thread",
            body.contains("Dispatchers.IO"),
        )
    }

    @Test
    fun pq_binding_is_read_off_the_main_thread() {
        val body = functionBody("service/ContactActions.kt", Regex("""fun\s+pqBinding\s*\("""))
        val mask = MainSourceTree.masked(MainSourceTree.file("service/ContactActions.kt").readText())
        assertTrue(
            "pqBinding is not a suspend function — callers run it on their own (main) thread",
            Regex("""suspend\s+fun\s+pqBinding\s*\(""").containsMatchIn(mask),
        )
        assertTrue("pqBinding does not switch to Dispatchers.IO", body.contains("Dispatchers.IO"))
    }
}
