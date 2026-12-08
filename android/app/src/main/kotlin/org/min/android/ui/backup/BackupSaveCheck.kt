// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import android.app.Activity
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.result.contract.ActivityResultContract
import timber.log.Timber

/** TASK-567: what the saved backup document holds, read back after the write. */
internal sealed interface BackupSaveVerdict {
    data class Saved(val bytes: Long) : BackupSaveVerdict
    data object NotSaved : BackupSaveVerdict
}

/**
 * TASK-567: a backup is saved only when the document holds every byte
 * written. A Redmi saved 0 bytes into the root of Downloads and Min said
 * nothing; the person learns of it at the restore, with the old phone gone.
 */
internal fun backupSaveVerdict(written: Long, onDisk: Long?): BackupSaveVerdict =
    if (written > 0 && onDisk == written) BackupSaveVerdict.Saved(written) else BackupSaveVerdict.NotSaved

/** TASK-567: the size of the document behind [uri] as the file system has it, not MediaStore. */
internal fun documentSize(resolver: ContentResolver, uri: Uri): Long? =
    runCatching { resolver.openFileDescriptor(uri, "r")?.use { it.statSize } }
        .onFailure { Timber.w(it, "backup size read failed") }
        .getOrNull()

/** TASK-567: the save picker's answer; [ok] tells a cancel from a picker that returned no file. */
internal data class SavePick(val uri: Uri?, val ok: Boolean)

/**
 * `ACTION_CREATE_DOCUMENT` that keeps the result code: `CreateDocument`
 * gives `null` both for a cancel and for an OK without a file, and the
 * second is what the Redmi most likely did (no line of Min's in its log).
 */
internal class CreateBackupDocument : ActivityResultContract<String, SavePick>() {
    override fun createIntent(context: Context, input: String): Intent =
        Intent(Intent.ACTION_CREATE_DOCUMENT)
            .setType("application/octet-stream")
            .putExtra(Intent.EXTRA_TITLE, input)

    override fun parseResult(resultCode: Int, intent: Intent?): SavePick {
        val uri = intent?.data.takeIf { resultCode == Activity.RESULT_OK }
        if (uri == null) {
            // uri=true with a non-OK code: the picker created a file and still answered "cancel".
            Timber.w(
                "backup save picker gave no file result=%d data=%b uri=%b",
                resultCode,
                intent != null,
                intent?.data != null,
            )
        } else {
            Timber.i("backup save picker gave %s", uri.authority)
        }
        return SavePick(uri, ok = resultCode == Activity.RESULT_OK)
    }
}
