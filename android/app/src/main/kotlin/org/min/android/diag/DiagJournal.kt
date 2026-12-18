// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.util.Base64
import java.io.File
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import org.min.android.BuildConfig
import org.min.android.security.sealedContactPrefs
import org.min.android.store.ContactPrefs
import timber.log.Timber
import uniffi.min_ffi.NodeMetrics
import uniffi.min_ffi.diagClear
import uniffi.min_ffi.diagExport
import uniffi.min_ffi.diagExportPaired
import uniffi.min_ffi.diagNote
import uniffi.min_ffi.diagStart
import uniffi.min_ffi.diagStop

/**
 * TASK-361: the app's side of the bug-report journal (the journal itself is
 * `min_ffi::diag`). On by default, with a switch on the About screen.
 *
 * The app owns two values the journal runs on: a 32-byte secret that names
 * the pseudonyms, sealed in prefs by the Keystore, and the journal's start
 * time. Both are replaced, and the journal deleted, when the user clears it
 * on the About screen ([rotate]); until then two reports from one phone share
 * their pseudonyms (TASK-464, decision 2026-10-25: sharing no longer
 * clears it).
 *
 * Every call here does Keystore or file I/O: call it off the main thread.
 */
object DiagJournal {
    /** Plain pref: the journal switch. Default ON (decision 2026-10-15). */
    const val KEY_ENABLED = "diag_journal"

    /** Sealed pref: the pseudonym secret, base64. */
    const val KEY_SECRET = "diag_journal_secret"

    /** Plain pref: when this journal began, Unix ms. */
    const val KEY_EPOCH = "diag_journal_epoch_ms"

    private const val SECRET_LEN = 32
    private const val DIR = "logs"
    private const val REPORT_FILE = "min-report.txt"

    /** Frames of an uncaught exception kept per throwable, and causes followed. */
    private const val CRASH_FRAMES = 24
    private const val CRASH_CAUSES = 4

    private val planted = AtomicBoolean(false)

    /** TASK-464: how many journals this process started; see [generation]. */
    private val started = AtomicLong(0)

    /** Which journal of this process is running; grows on every start and rotation. */
    fun generation(): Long = started.get()

    /** TASK-464 bug 3: lines logged before the first start wait here. */
    private const val EARLY_MAX = 256
    private val early = EarlyLines(EARLY_MAX) { level, tag, text -> diagNote(level.toString(), tag, text) }

    /** Completed when the first start attempt of this process has ended. */
    private val firstStart = CompletableDeferred<Unit>()

    /**
     * Plant the journal's Timber tree now, on the main thread at app start;
     * its lines wait in [early] until [start] opens the journal.
     */
    fun plant() {
        if (planted.compareAndSet(false, true)) Timber.plant(DiagTree(early::note))
    }

    /**
     * Wait, at most [timeoutMs], for the first start attempt to end, so the
     * node's own lines (written from Rust, which does not wait) land in it.
     */
    suspend fun awaitStarted(timeoutMs: Long) {
        withTimeoutOrNull(timeoutMs) { firstStart.await() }
    }

    fun dir(context: Context): File = File(context.filesDir, DIR).apply { mkdirs() }

    fun isEnabled(prefs: SharedPreferences): Boolean = prefs.getBoolean(KEY_ENABLED, true)

    /** Start the journal if it is on; a no-op otherwise. */
    fun start(context: Context, prefs: SharedPreferences) {
        try {
            if (open(context, prefs)) {
                plant()
                early.open()
            }
        } finally {
            firstStart.complete(Unit)
        }
    }

    /** Whether the journal is now running. */
    private fun open(context: Context, prefs: SharedPreferences): Boolean {
        if (!isEnabled(prefs)) return false
        val sealed = sealedContactPrefs(prefs)
        var secret = sealed.getString(KEY_SECRET)
            ?.let { Base64.decode(it, Base64.NO_WRAP) }
            ?.takeIf { it.size == SECRET_LEN }
        val epoch = prefs.getLong(KEY_EPOCH, 0L)
        if (secret == null || epoch <= 0L) {
            // Lines pseudonymized under a lost secret cannot share a file
            // with new ones: the same peer would read as two.
            diagClear(dir(context).absolutePath)
            secret = ByteArray(SECRET_LEN).also { SecureRandom().nextBytes(it) }
            putSealed(sealed, KEY_SECRET, Base64.encodeToString(secret, Base64.NO_WRAP))
            prefs.edit().putLong(KEY_EPOCH, System.currentTimeMillis()).apply()
        }
        try {
            diagStart(dir(context).absolutePath, secret, prefs.getLong(KEY_EPOCH, 0L).toULong())
        } finally {
            secret.fill(0)
        }
        started.incrementAndGet()
        return true
    }

    /** Turn the journal on or off; off deletes it and its secret. */
    fun setEnabled(context: Context, prefs: SharedPreferences, on: Boolean) {
        prefs.edit().putBoolean(KEY_ENABLED, on).apply()
        if (on) {
            start(context, prefs)
        } else {
            forget(context, prefs)
            File(dir(context), REPORT_FILE).delete()
        }
    }

    /** The Clear button: a new journal under a new secret and start time. */
    fun rotate(context: Context, prefs: SharedPreferences) {
        forget(context, prefs)
        start(context, prefs)
    }

    /** A sealed write, the way `MinApp.putSealed` does it. */
    private fun putSealed(sealed: ContactPrefs, key: String, value: String) {
        sealed.putString(key, value)
    }

    private fun forget(context: Context, prefs: SharedPreferences) {
        diagClear(dir(context).absolutePath)
        sealedContactPrefs(prefs).remove(KEY_SECRET)
        prefs.edit().remove(KEY_EPOCH).apply()
    }

    /**
     * The journal so far; empty when it is off. With a pair [code] (sent by
     * whoever asked for the report) and the [peerHashHex] on the other end,
     * that peer and the Links bound to it are renamed under the code, so the
     * two reports name them alike; other names stay private (TASK-497).
     */
    fun journal(
        context: Context,
        prefs: SharedPreferences,
        code: ByteArray? = null,
        peerHashHex: String? = null,
    ): String {
        if (!isEnabled(prefs)) return ""
        val dir = dir(context).absolutePath
        return if (code == null || peerHashHex == null) {
            diagExport(dir)
        } else {
            diagExportPaired(dir, code, peerHashHex)
        }
    }

    /** Write [text] where the share sheet can read it. */
    fun reportFile(context: Context, text: String): File =
        File(dir(context), REPORT_FILE).apply { writeText(text) }

    /**
     * The report header: the build, the OS, the device model and the node
     * [metrics]. The model only — no serial, ANDROID_ID or IMEI (our
     * decision 2026-10-15). The journal's start is a date without the hour;
     * its lines carry offsets from it.
     *
     * TASK-464: the span of [journal]'s offsets and where the report itself
     * stands on that scale, so a reader sees how much time the lines cover
     * and how stale the last one is; and the process uptime, since the node
     * counters count from the process start, not from the journal's.
     *
     * TASK-644: [glass] — what the glass of this phone does and why, read
     * when the report is built (the journal's own line is once per process
     * and goes with a rotation).
     *
     * TASK-834: [readReceipts] — the one read setting: off, this phone
     * sends no receipt and shows no ✓✓, which the journal alone cannot tell
     * from a receipt lost on the way.
     */
    fun header(
        prefs: SharedPreferences,
        metrics: String?,
        paired: Boolean = false,
        journal: String = "",
        uptimeMs: Long? = null,
        glass: String? = null,
        readReceipts: Boolean? = null,
    ): String {
        val epochMs = prefs.getLong(KEY_EPOCH, 0L)
        val since = if (epochMs > 0L) utcDate(epochMs) else "-"
        val offsets = lineOffsets(journal)
        val nowMs = if (epochMs > 0L) (System.currentTimeMillis() - epochMs).coerceAtLeast(0L) else null
        return buildString {
            append("Min bug report\n")
            append("app: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) build ${BuildConfig.GIT_SHA}\n")
            append("android: ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})\n")
            append("device: ${Build.MANUFACTURER} ${Build.MODEL}\n")
            if (glass != null) append(glass).append('\n')
            if (readReceipts != null) append("read receipts: ${if (readReceipts) "on" else "off"}\n")
            append("journal since: $since UTC; a line starts with ms since then\n")
            val span = if (offsets.isEmpty()) "no lines" else "${offsets.first()}..${offsets.last()} ms, ${offsets.size} lines"
            append("journal span: $span; report at ${nowMs ?: "-"} ms\n")
            if (paired) append("pair report: a #name is the same peer in the other side's report\n")
            if (uptimeMs != null) append("process uptime: $uptimeMs ms; the counters below count from the process start\n")
            if (metrics != null) append(metrics).append('\n')
        }
    }

    /** The leading offsets of [journal]'s lines, in file order. */
    internal fun lineOffsets(journal: String): List<Long> =
        journal.lineSequence().mapNotNull { it.substringBefore(' ').toLongOrNull() }.toList()

    private fun utcDate(ms: Long): String =
        SimpleDateFormat("yyyy-MM-dd", Locale.ROOT)
            .apply { timeZone = TimeZone.getTimeZone("UTC") }
            .format(Date(ms))

    /** The node counters as one journal line. */
    fun metricsLine(m: NodeMetrics): String =
        "metrics rx=${m.rxMessages} tx=${m.txMessages} spooled=${m.spooledMessages} " +
            "dropped=${m.droppedEvents} ble_dropped=${m.bleChunksDropped}"

    /**
     * TASK-387: what the node sent, by mechanism, as `name=frames/bytes/copies`
     * in the markup of min-sim's `tx_by_ctx`. Report header only: the counters
     * move on every announce, so in the periodic line they would spend the
     * journal's week on an idle phone.
     */
    fun txCtxLine(m: NodeMetrics): String =
        if (m.txByCtx.isEmpty()) {
            "tx_ctx none"
        } else {
            m.txByCtx.joinToString(" ", prefix = "tx_ctx ") { "${it.ctx}=${it.frames}/${it.bytes}/${it.copies}" }
        }

    /**
     * An uncaught exception: class names and frames, no messages (free
     * text), then the journal is stopped so the queue reaches the disk
     * before the process dies.
     */
    fun crash(thread: Thread, throwable: Throwable) {
        diagNote("E", "crash", "uncaught on thread ${thread.name}")
        var t: Throwable? = throwable
        var depth = 0
        while (t != null && depth <= CRASH_CAUSES) {
            val head = if (depth == 0) "" else "caused by "
            diagNote("E", "crash", head + t.javaClass.name)
            t.stackTrace.take(CRASH_FRAMES).forEach { diagNote("E", "crash", "  at $it") }
            t = t.cause
            depth++
        }
        diagStop()
    }
}
