// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import org.min.android.MinApp
import java.time.Duration

/**
 * Copies a secret (the recovery phrase, a contact-card link) or a message's
 * text to the clipboard marked sensitive and clears it after the delay the
 * user chose in Privacy, [CLEAR_AFTER] by default (TASK-193, TASK-595).
 *
 * The mark is set on every API level: the platform constant exists from API 33,
 * but the extra key is a plain string that keyboards and clipboard sync read
 * on older releases too.
 */
object SensitiveClipboard {
    /** `ClipDescription.EXTRA_IS_SENSITIVE`, spelled out for API < 33. */
    const val EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"

    /** How long the secret may stay on the clipboard unless the user chose otherwise. */
    val CLEAR_AFTER: Duration = Duration.ofSeconds(60)

    /** The delays the user may choose from, shortest first. */
    val CLEAR_AFTER_CHOICES: List<Duration> = listOf(Duration.ofSeconds(30), CLEAR_AFTER)

    private const val LABEL = "min-secret"

    /** Counts the copies: a timer clears only the clip it was started for. */
    private var copies = 0L

    /** The delay the user chose; [CLEAR_AFTER] outside the app (a bare test context). */
    fun clearAfter(context: Context): Duration {
        val chosen = (context.applicationContext as? MinApp)?.clipboardClearSeconds
        return CLEAR_AFTER_CHOICES.firstOrNull { it.seconds.toInt() == chosen } ?: CLEAR_AFTER
    }

    /** The clip for [secret], marked sensitive. */
    fun clip(secret: String): ClipData =
        ClipData.newPlainText(LABEL, secret).apply {
            description.extras = PersistableBundle().apply {
                putBoolean(EXTRA_IS_SENSITIVE, true)
            }
        }

    /**
     * Puts [secret] on the clipboard and schedules its removal. A newer clip
     * the user copied meanwhile is left alone, a later copy made here
     * included: that one has a timer of its own. When the clipboard is not
     * readable (another app has focus) the clip is cleared anyway, because a
     * lost clip costs less than a leaked secret. Main thread only.
     */
    fun copy(context: Context, secret: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(clip(secret))
        val mine = ++copies
        Handler(Looper.getMainLooper()).postDelayed(
            {
                val label = cm.primaryClipDescription?.label
                if (mine == copies && (label == null || label == LABEL)) cm.clearPrimaryClip()
            },
            clearAfter(context).toMillis(),
        )
    }
}
