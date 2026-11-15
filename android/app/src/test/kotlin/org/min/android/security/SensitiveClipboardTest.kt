// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Looper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import java.time.Duration

/** TASK-193: the recovery phrase leaves the clipboard marked and short-lived. */
@RunWith(RobolectricTestRunner::class)
class SensitiveClipboardTest {

    private val ctx: Context = RuntimeEnvironment.getApplication()
    private val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    @Test
    fun the_clip_is_marked_sensitive() {
        val clip = SensitiveClipboard.clip("alpha beta")
        assertTrue(clip.description.extras.getBoolean(SensitiveClipboard.EXTRA_IS_SENSITIVE))
        assertEquals("alpha beta", clip.getItemAt(0).text.toString())
    }

    @Test
    fun the_copied_secret_is_cleared_after_the_timeout() {
        SensitiveClipboard.copy(ctx, "alpha beta")
        assertTrue(cm.hasPrimaryClip())

        shadowOf(Looper.getMainLooper()).idleFor(SensitiveClipboard.CLEAR_AFTER.minusSeconds(1))
        assertTrue("cleared too early", cm.hasPrimaryClip())

        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        assertFalse("secret still on the clipboard", cm.hasPrimaryClip())
    }

    @Test
    fun a_later_copy_is_not_cleared_by_the_timer_of_an_earlier_one() {
        SensitiveClipboard.copy(ctx, "first")
        shadowOf(Looper.getMainLooper()).idleFor(SensitiveClipboard.CLEAR_AFTER.minusSeconds(10))
        SensitiveClipboard.copy(ctx, "second")

        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(20))
        assertEquals("second", cm.primaryClip?.getItemAt(0)?.text?.toString())

        shadowOf(Looper.getMainLooper()).idleFor(SensitiveClipboard.CLEAR_AFTER)
        assertFalse("the later copy still on the clipboard", cm.hasPrimaryClip())
    }

    @Test
    fun the_delay_is_the_one_chosen_in_privacy() {
        val app = ctx.applicationContext as MinApp
        app.clipboardClearSeconds = 30
        try {
            SensitiveClipboard.copy(ctx, "alpha beta")
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(29))
            assertTrue("cleared too early", cm.hasPrimaryClip())
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
            assertFalse("still there after the chosen delay", cm.hasPrimaryClip())

            // A value no choice names falls back to the default.
            app.clipboardClearSeconds = 7
            assertEquals(SensitiveClipboard.CLEAR_AFTER, SensitiveClipboard.clearAfter(ctx))
        } finally {
            app.clipboardClearSeconds = SensitiveClipboard.CLEAR_AFTER.seconds.toInt()
        }
    }

    @Test
    fun a_newer_clip_of_the_user_survives_the_timeout() {
        SensitiveClipboard.copy(ctx, "alpha beta")
        cm.setPrimaryClip(ClipData.newPlainText("user", "shopping list"))

        shadowOf(Looper.getMainLooper()).idleFor(SensitiveClipboard.CLEAR_AFTER.plusSeconds(1))
        assertEquals("shopping list", cm.primaryClip!!.getItemAt(0).text.toString())
    }
}
