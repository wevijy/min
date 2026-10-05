// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-213 (AUDIT-3, LOW): the group and roster invite QRs were shown in a
 * `MinDialog` without FLAG_SECURE. An invite is a capability — whoever
 * scans it joins — so a screenshot or a screen recording of the dialog
 * hands out membership. Full-screen secrets use `SecretOnScreen()`; a
 * dialog has its own window and takes `MinDialog(secure = true)`.
 *
 * The rule is checked by class, not by site: every `MinDialog` under `ui/`
 * that draws a `QrImage` is listed, and each one must be either secure or
 * named here as public material. A new QR dialog fails this test until
 * someone decides which it is.
 *
 * Instrument: [MainSourceTree] (parser over the source text, not the
 * compiler). The verdict carries the count of QR dialogs it found.
 */
class QrDialogSecurityPolicyTest {

    /** QR dialogs that must not be captured: an invite grants membership. */
    private val secret = setOf(
        "ui/groups/GroupChatScreen.kt InviteQrDialog",
        "ui/rosters/RosterViewScreen.kt InviteDialog",
    )

    /** QR dialogs with public content: a channel pointer (id + card hash). */
    private val public = setOf(
        "ui/channels/ChannelDiscoveryScreen.kt ChannelDiscoveryScreen",
    )

    private val dialogHead = Regex("""\bMinDialog\s*\(""")
    private val funHead = Regex("""\bfun\s+(\w+)\s*\(""")
    private val secureArg = Regex("""\bsecure\s*=\s*true\b""")

    private data class QrDialog(val site: String, val secure: Boolean)

    private fun qrDialogs(): List<QrDialog> {
        val found = mutableListOf<QrDialog>()
        for (file in MainSourceTree.files().filter { MainSourceTree.relative(it).startsWith("ui") }) {
            val mask = MainSourceTree.masked(file.readText())
            for (m in dialogHead.findAll(mask)) {
                val open = m.range.last
                val close = MainSourceTree.matching(mask, open)
                if (close < 0) continue
                val args = mask.substring(open, close + 1)
                if (!args.contains("QrImage(")) continue
                val owner = funHead.findAll(mask.substring(0, m.range.first)).lastOrNull()?.groupValues?.get(1)
                found += QrDialog("${MainSourceTree.relative(file)} $owner", secureArg.containsMatchIn(args))
            }
        }
        return found
    }

    @Test
    fun every_qr_dialog_is_classified_and_invite_qrs_are_secure() {
        val dialogs = qrDialogs()
        // Counter of what was read: the classified sites must all be found.
        assertEquals(
            "QR dialogs found (${dialogs.size}) differ from the classified set",
            (secret + public).sorted(),
            dialogs.map { it.site }.sorted(),
        )
        assertEquals(
            "an invite QR dialog can be captured — it needs MinDialog(secure = true)",
            emptyList<String>(),
            dialogs.filter { it.site in secret && !it.secure }.map { it.site },
        )
    }
}
