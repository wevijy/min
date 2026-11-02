// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `F8-leave-warn-ui` — the warning on leaving a group names BOTH
 * consequences, in both languages.
 *
 * "Leave group" on our side = a local tombstone: MLS state zeroed, the row kept for rejoin.
 * We send no native SelfRemove (`GROUP-SELF-REMOVE-NO-PROPOSAL`); the fan-out
 * `min:mls_left` is a UI hint, not a wire Commit: the others' epoch advances only
 * with a later `RemoveGroupMember` from the owner
 * (`crates/min-node/src/events.rs:851-863`). Until then
 * the remaining members keep encrypting
 * to the departed member's leaf as well.
 *
 * The dialog promised only deleting local messages — the same class as a stale
 * comment: the reader trusts the promise whole. The promise is checked, not the text:
 * the distinguishing words are searched for, not the exact wording.
 */
class GroupLeaveWarningTest {

    /** Locale → (word for local deletion, word for the owner, word for the key). */
    private val locales = mapOf(
        "values" to Triple("removed", "owner", "to you"),
        "values-ru" to Triple("удален", "владелец", "и вам"),
    )

    private fun resRoot(): File {
        // The Gradle test working dir is the module dir; we do not rely on it
        // silently — if the tree is not found, the test must go red.
        val candidates =
            listOf(File("src/main/res"), File("app/src/main/res"), File("android/app/src/main/res"))
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue("src/main/res not found (cwd=${File(".").absolutePath}) — the probe is broken", root != null)
        return root!!
    }

    private fun leaveBody(locale: String): String {
        val xml = File(resRoot(), "$locale/strings.xml")
        assertTrue("missing ${xml.path}", xml.isFile)
        val m = Regex("""<string name="group_leave_body">(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
            .find(xml.readText())
        assertTrue("no group_leave_body in $locale — the probe is looking in the wrong place", m != null)
        return m!!.groupValues[1]
    }

    @Test
    fun the_leave_dialog_names_both_consequences_in_every_locale() {
        var checked = 0
        val offenders = mutableListOf<String>()
        for ((locale, words) in locales) {
            checked++
            val body = leaveBody(locale).lowercase()
            val (localWipe, owner, key) = words
            if (!body.contains(localWipe)) offenders += "$locale: does not promise deleting local messages"
            if (!body.contains(owner)) offenders += "$locale: does not say the owner removes for good"
            if (!body.contains(key)) offenders += "$locale: does not say messages keep reaching the leaver"
        }
        assertEquals("locales examined", locales.size, checked)
        assertEquals("leave warning is incomplete: $offenders", emptyList<String>(), offenders)
    }
}
