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

/** TASK-567: what the backup screen does with the save picker's answer. */
internal enum class SaveAnswer {
    /** Cancelled in the picker: nothing to say. */
    CANCELLED,

    /** The picker said OK without a file: the save did not happen. */
    NO_FILE,

    /** TASK-190: the screen was recreated and the passphrase it held is gone. */
    NO_PASSPHRASE,

    /** The session locked while the picker was open: the PIN screen replaces this one. */
    UNDER_LOCK,

    /** Write the backup into the file. */
    WRITE,
}

internal fun saveAnswer(hasFile: Boolean, ok: Boolean, hasPassphrase: Boolean, locked: Boolean): SaveAnswer = when {
    !hasFile -> if (ok) SaveAnswer.NO_FILE else SaveAnswer.CANCELLED
    !hasPassphrase -> SaveAnswer.NO_PASSPHRASE
    locked -> SaveAnswer.UNDER_LOCK
    else -> SaveAnswer.WRITE
}

/**
 * TASK-567: a backup save the app lock cut short, followed past the backup
 * screen. The PIN screen replaces the app's composition (`GatedApp`), and
 * with it the backup screen, its note and the write it started. Measured on
 * the emulator (API 35, picker kept open past the relock grace), both ways:
 * the answer reached no screen and the picker's file stayed 0 bytes, or the
 * write started and was cancelled with the screen; after the PIN, silence.
 *
 * The backup screen [armed] the watch before it opens the picker; `MainActivity`,
 * which outlives the lock, sees the launch ([started]) and, once the result is
 * dispatched, the answer no screen [taken] ([unclaimed]): it removes that
 * file. A screen that could not finish [mark]s it. The next backup screen
 * tells the user ([takeLost]).
 */
class BackupSaveWatch {
    private var armed = false
    private var requestCode: Int? = null
    private var lost = false

    @Synchronized
    fun armed() {
        armed = true
        requestCode = null
    }

    /** An activity started for a result; the armed save picker is the first that creates a document. */
    @Synchronized
    fun started(requestCode: Int, createsDocument: Boolean) {
        if (!armed || !createsDocument) return
        armed = false
        this.requestCode = requestCode
    }

    /** The answer reached the backup screen; it tells the outcome itself. */
    @Synchronized
    fun taken() {
        armed = false
        requestCode = null
        lost = false
    }

    /**
     * After the result of [requestCode] was dispatched: true when it was the
     * save picker's, no screen took it, and it [gaveDocument] to remove.
     */
    @Synchronized
    fun unclaimed(requestCode: Int, gaveDocument: Boolean): Boolean {
        if (this.requestCode != requestCode) return false
        this.requestCode = null
        if (gaveDocument) lost = true
        return gaveDocument
    }

    /** The screen took the answer but the save could not finish under the lock. */
    @Synchronized
    fun mark() {
        lost = true
    }

    @Synchronized
    fun takeLost(): Boolean = lost.also { lost = false }
}
