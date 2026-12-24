// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/** TASK-874: every QR is read in the app's own sheet, and one code is taken once. */
class QrScanSheetTest {

    @Test
    fun no_screen_opens_the_old_scanner() {
        val files = MainSourceTree.files()
        fun uses(what: String) = files
            .filter { MainSourceTree.countOf(MainSourceTree.masked(it.readText()), what) > 0 }
            .map { MainSourceTree.relative(it) }
        assertTrue("files read: ${files.size}", files.size > 100)
        assertEquals("the capture activity is launched", emptyList<String>(), uses("ScanContract("))
        assertEquals(
            "control: the screens that scan",
            listOf("ui/chats/NewChatDialog.kt", "ui/contacts/QrScanSheet.kt", "ui/rosters/RostersScreen.kt", "ui/settings/NodesGroup.kt"),
            uses("QrScanSheet(").sorted(),
        )
    }

    /** The sheet films invites, so its window is secure with every toggle off (TASK-213). */
    @Test
    fun the_scan_sheet_is_secure_always() {
        val text = MainSourceTree.masked(MainSourceTree.file("ui/contacts/QrScanSheet.kt").readText())
        assertEquals(1, MainSourceTree.countOf(text, "MinSheet(onDismiss = onDismiss, secure = true)"))
    }

    @Test
    fun a_code_taken_is_not_taken_again() {
        val gate = ScanGate()
        val taken = mutableListOf<String>()
        val refused = mutableListOf<Int>()
        val onCode = { text: String -> if (text == "bad") 7 else null.also { taken += text } }
        listOf("bad", "good", "good", "bad").forEach { gate.offer(it, onCode, refused::add) }
        assertEquals(listOf("good"), taken)
        assertEquals(listOf(7), refused)
    }
}
