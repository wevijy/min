// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-464 bug 1: the journal rotated as soon as the share sheet opened, so
 * a share the user cancelled still lost the journal. Decision
 * 2026-10-25: sharing never clears it; only the About screen's Clear button
 * does. So the one call of `DiagJournal.rotate` in the app sits in that
 * button's handler, and the share path holds none.
 *
 * Instrument: [MainSourceTree] (a text parser over masked source); the count
 * of files read is the proof it ran.
 */
class ReportShareTest {

    @Test
    fun only_the_clear_button_rotates_the_journal() {
        val files = MainSourceTree.files()
        val calls = sortedMapOf<String, Int>()
        for (file in files) {
            val n = MainSourceTree.countOf(MainSourceTree.masked(file.readText()), "DiagJournal.rotate(")
            if (n > 0) calls[MainSourceTree.relative(file)] = n
        }
        assertTrue("files read: ${files.size}", files.size > 100)
        assertEquals(sortedMapOf("ui/about/AboutScreen.kt" to 1), calls)

        val about = MainSourceTree.masked(MainSourceTree.file("ui/about/AboutScreen.kt").readText())
        val handler = about.indexOf("fun clearJournal()")
        assertTrue("the Clear handler exists", handler >= 0)
        val body = about.substring(handler, MainSourceTree.matching(about, about.indexOf('{', handler)))
        assertTrue("the rotation is in the Clear handler", body.contains("DiagJournal.rotate("))
        // TASK-554: the button asks first; the confirmation calls the handler.
        assertTrue("the Clear button asks first", about.contains("onClick = { confirmClear = true }"))
        assertTrue("the confirmation calls it", Regex("""confirmClear = false\s+clearJournal\(\)""").containsMatchIn(about))
    }
}
