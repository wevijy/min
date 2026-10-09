// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertTrue

/**
 * An instrument "main-module source text" for rules that have no
 * runtime in plain JVM.
 *
 * What sets the keyboardType of a field, whether it is `remember` or `rememberSaveable`, in
 * which dispatcher a call runs — all of these are properties of `@Composable`
 * functions and lifecycle observers. Measuring them by execution means bringing up the Compose
 * runtime
 * or Robolectric, i.e. adding a new dependency for the sake of four rules.
 * Precedent and the same rationale — [SealedPrefsDisciplineTest].
 *
 * The boundary of the instrument is named honestly: this is a text parser, not a compiler. So
 * each rule prints, next to its verdict, a counter of what it examined and
 * checks it against an independent count — zero and an undercount must read as
 * "the template does not know the shape", not as "there are no violations".
 */
internal object MainSourceTree {

    /**
     * The root of the main sources is the PACKAGE directory, not the source set: under
     * `src/main/kotlin` lies exactly one package, and a coordinate such as
     * `ui/chat/ChatScreen.kt` matches the one the backlog entry names
     * for the site. The Gradle test working directory = the module directory, but this cannot be
     * relied upon silently: no directory ⇒ a red arm, not an empty parse.
     */
    fun root(): File {
        val candidates = listOf(
            File("src/main/kotlin/org/min/android"),
            File("app/src/main/kotlin/org/min/android"),
            File("android/app/src/main/kotlin/org/min/android"),
        )
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue(
            "source directory not found (cwd=${File(".").absolutePath}) — the probe is broken",
            root != null,
        )
        return root!!
    }

    /** All `.kt` files of the main module. */
    fun files(): List<File> =
        root().walkTopDown().filter { it.isFile && it.extension == "kt" }.sorted().toList()

    /** The file path relative to [root] — a stable coordinate for messages. */
    fun relative(file: File): String = file.relativeTo(root()).path

    /** The named site by its path from [root]. No file ⇒ a red arm, not an empty parse. */
    fun file(relative: String): File {
        val f = File(root(), relative)
        assertTrue("no file $relative — the probe is looking in the wrong place (file moved?)", f.isFile)
        return f
    }

    /** Line number by the offset in the text (1-based). */
    fun lineAt(text: String, offset: Int): Int =
        text.substring(0, offset).count { it == '\n' } + 1

    /**
     * The same text of the same length, but the contents of comments, string and
     * character literals are filled with spaces.
     *
     * Offsets are preserved one to one, so by the mask one can balance
     * brackets and search substrings, and count line numbers against the source. Without
     * the mask both go wrong: in this tree comments are longer than the code, and the
     * words `keyboardOptions`, `rememberSaveable`, `disarm` occur in them
     * exactly where their absence is checked.
     */
    fun masked(text: String): String {
        val out = StringBuilder(text.length)
        var i = 0
        val n = text.length
        while (i < n) {
            val c = text[i]
            when {
                c == '/' && i + 1 < n && text[i + 1] == '/' -> {
                    while (i < n && text[i] != '\n') {
                        out.append(' ')
                        i++
                    }
                }
                c == '/' && i + 1 < n && text[i + 1] == '*' -> {
                    // Kotlin block comments nest — we count the depth.
                    var depth = 0
                    while (i < n) {
                        if (text[i] == '/' && i + 1 < n && text[i + 1] == '*') {
                            depth++
                            out.append("  ")
                            i += 2
                        } else if (text[i] == '*' && i + 1 < n && text[i + 1] == '/') {
                            depth--
                            out.append("  ")
                            i += 2
                            if (depth == 0) break
                        } else {
                            out.append(if (text[i] == '\n') '\n' else ' ')
                            i++
                        }
                    }
                }
                text.startsWith("\"\"\"", i) -> {
                    out.append("   ")
                    i += 3
                    while (i < n && !text.startsWith("\"\"\"", i)) {
                        out.append(if (text[i] == '\n') '\n' else ' ')
                        i++
                    }
                    if (i < n) {
                        out.append("   ")
                        i += 3
                    }
                }
                c == '"' || c == '\'' -> {
                    val quote = c
                    out.append(' ')
                    i++
                    while (i < n && text[i] != quote && text[i] != '\n') {
                        if (text[i] == '\\' && i + 1 < n) {
                            out.append("  ")
                            i += 2
                        } else {
                            out.append(' ')
                            i++
                        }
                    }
                    if (i < n && text[i] == quote) {
                        out.append(' ')
                        i++
                    }
                }
                else -> {
                    out.append(c)
                    i++
                }
            }
        }
        check(out.length == text.length) {
            "the mask changed the length (${out.length} vs ${text.length}) — offsets are wrong"
        }
        return out.toString()
    }

    /**
     * The index of the paired closing character for the opening one at [openIndex].
     * Count over the [masked] text, otherwise a bracket from a string or comment
     * skews the balance. `-1` = there is no pair.
     */
    fun matching(masked: String, openIndex: Int): Int {
        val open = masked[openIndex]
        val close = when (open) {
            '(' -> ')'
            '{' -> '}'
            '[' -> ']'
            else -> error("not an opening bracket: '$open'")
        }
        var depth = 0
        var i = openIndex
        while (i < masked.length) {
            when (masked[i]) {
                open -> depth++
                close -> {
                    depth--
                    if (depth == 0) return i
                }
            }
            i++
        }
        return -1
    }

    /** How many times [needle] occurs in [haystack] — an independent count. */
    fun countOf(haystack: String, needle: String): Int {
        var from = 0
        var count = 0
        while (true) {
            val at = haystack.indexOf(needle, from)
            if (at < 0) return count
            count++
            from = at + needle.length
        }
    }
}
