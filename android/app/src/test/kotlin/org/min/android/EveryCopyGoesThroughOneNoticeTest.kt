// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-724: whether a copy is confirmed by Min or left to the system's
 * clipboard preview (Android 13+) is decided in one place,
 * `MinNotices.copied`. A copy site that says "Copied" by itself would bring
 * the double confirmation back on new Android versions — so every site that
 * writes the clipboard confirms through one of the two funnels:
 * `MinNotices.copied(` directly, or a `CopyFeedback` (`.copied()`), whose
 * `rememberCopyFeedback` calls `MinNotices.copied`.
 *
 * Instrument: the main-module source text ([MainSourceTree]), comments and
 * strings masked. The writer count is printed and must cover the known
 * sites, so a zero cannot pass as "no copy sites".
 */
class EveryCopyGoesThroughOneNoticeTest {

    private val writesClipboard = Regex("""SensitiveClipboard\.copy\(|\.setText\(\s*AnnotatedString\(|setPrimaryClip\(""")
    private val confirms = Regex("""MinNotices\.copied\(|\.copied\(\)""")
    private val sayCall = Regex("""MinNotices\.say\(([^)]*)""")

    @Test
    fun every_copy_goes_through_one_notice() {
        val files = MainSourceTree.files()
        val writers = mutableListOf<String>()
        val unconfirmed = mutableListOf<String>()
        val saysCopied = mutableListOf<String>()
        for (f in files) {
            val rel = MainSourceTree.relative(f)
            val masked = MainSourceTree.masked(f.readText())
            if (rel != "security/SensitiveClipboard.kt" && writesClipboard.containsMatchIn(masked)) {
                writers += rel
                if (!confirms.containsMatchIn(masked)) unconfirmed += rel
            }
            sayCall.findAll(masked).filter { it.groupValues[1].contains("copied") }.forEach {
                saysCopied += "$rel:${MainSourceTree.lineAt(masked, it.range.first)}"
            }
        }
        println("every_copy_goes_through_one_notice: examined ${files.size} files, clipboard writers $writers")
        // Four known sites since TASK-809 took the address copy off Account (About copies through CopyFeedback.kt).
        assertTrue("only ${writers.size} clipboard writers found: $writers — the scan misses a shape", writers.size >= 4)
        assertEquals("these copy without confirming through MinNotices.copied/CopyFeedback", emptyList<String>(), unconfirmed)
        assertEquals("these say \"copied\" by themselves (use MinNotices.copied)", emptyList<String>(), saysCopied)

        val funnel = MainSourceTree.masked(MainSourceTree.file("ui/components/CopyFeedback.kt").readText())
        assertTrue("rememberCopyFeedback no longer confirms through MinNotices.copied", funnel.contains("MinNotices.copied("))
        assertTrue("CopyFeedback says a notice past the one rule", !funnel.contains("MinNotices.say("))
    }
}
