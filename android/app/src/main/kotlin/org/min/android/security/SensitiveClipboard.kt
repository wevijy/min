// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.time.Duration

/**
 * Copies a secret (the recovery phrase, a contact-card link) to the clipboard
 * marked sensitive and clears it after [CLEAR_AFTER] (TASK-193, TASK-595).
 *
 * The mark is set on every API level: the platform constant exists from API 33,
 * but the extra key is a plain string that keyboards and clipboard sync read
 * on older releases too.
 */
object SensitiveClipboard {
    /** `ClipDescription.EXTRA_IS_SENSITIVE`, spelled out for API < 33. */
    const val EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"

    /** How long the secret may stay on the clipboard. */
    val CLEAR_AFTER: Duration = Duration.ofSeconds(60)

    private const val LABEL = "min-secret"

    /** The clip for [secret], marked sensitive. */
    fun clip(secret: String): ClipData =
        ClipData.newPlainText(LABEL, secret).apply {
            description.extras = PersistableBundle().apply {
                putBoolean(EXTRA_IS_SENSITIVE, true)
            }
        }

    /**
     * Puts [secret] on the clipboard and schedules its removal. A newer clip
     * the user copied meanwhile is left alone; when the clipboard is not
     * readable (another app has focus) the clip is cleared anyway, because a
     * lost clip costs less than a leaked secret.
     */
    fun copy(context: Context, secret: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(clip(secret))
        Handler(Looper.getMainLooper()).postDelayed(
            {
                val label = cm.primaryClipDescription?.label
                if (label == null || label == LABEL) cm.clearPrimaryClip()
            },
            CLEAR_AFTER.toMillis(),
        )
    }
}
