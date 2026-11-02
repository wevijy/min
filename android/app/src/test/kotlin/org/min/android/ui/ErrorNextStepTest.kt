// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-554 AC#4: an error says what the user can do next
 * (`ux-ui/references/copy.md`: what → why → what to do). These texts named
 * only the failure ("Could not …"). Lexical: each must carry one of the
 * next-step verbs of its language.
 */
@RunWith(RobolectricTestRunner::class)
class ErrorNextStepTest {

    private val errors = listOf(
        R.string.id_err_no_profile, R.string.id_err_load,
        R.string.backup_share_fail, R.string.backup_export_fail, R.string.backup_too_big, R.string.backup_restore_fail,
        R.string.rosters_invite_error, R.string.rosters_err_load, R.string.rosters_err_view_load,
        R.string.rosters_err_delete, R.string.rosters_err_leave, R.string.rosters_err_member_remove,
        R.string.rosters_err_member_block, R.string.licenses_error, R.string.channel_err_create,
        R.string.channel_err_invite, R.string.file_refused_over_limit, R.string.file_refused_corrupt,
        R.string.file_refused, R.string.voice_failed, R.string.viewer_failed, R.string.nfc_err_import,
        R.string.nfc_err_export, R.string.cfg_ignored_read, R.string.cfg_ignored_malformed,
        R.string.cfg_ignored_unsupported, R.string.cfg_ignored_unknown, R.string.err_group_action,
        R.string.err_group_member_remove,
    )

    private val english = Regex(
        """\b(try again|check|restart|restore|open|pick|raise|ask|save|turn on|unlock)\b""",
        RegexOption.IGNORE_CASE,
    )
    private val russian = Regex(
        """(попробуйте|проверьте|перезапустите|восстановите|откройте|выберите|увеличьте|попросите|сохраните|включите|разблокируйте)""",
        RegexOption.IGNORE_CASE,
    )

    private fun silent(next: Regex): List<String> {
        val res = RuntimeEnvironment.getApplication().resources
        return errors.map { res.getResourceEntryName(it) to res.getString(it) }
            .filterNot { (_, text) -> next.containsMatchIn(text) }
            .map { (name, text) -> "$name: $text" }
    }

    @Test
    fun errorStringsNameNextStep() {
        assertEquals("examined ${errors.size}; no next step", emptyList<String>(), silent(english))
    }

    @Test
    @Config(qualifiers = "ru")
    fun russian_error_strings_name_the_next_step_too() {
        assertEquals("examined ${errors.size}; no next step", emptyList<String>(), silent(russian))
    }
}
