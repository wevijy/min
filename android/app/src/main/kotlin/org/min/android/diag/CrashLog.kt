// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import android.content.Context
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter

/**
 * PROD-OBS-CRASH: catches unhandled Kotlin exceptions and appends the
 * stacktrace to a rotating file `filesDir/logs/crash.log`, then delegates to
 * the previous default handler (the system dialog / restart are preserved).
 *
 * Why: in the release build Timber does not get planted (privacy — zero logs
 * in logcat), so Kotlin crashes in production are undiagnosable. The Rust logcat bridge
 * (`paranoid_android`) covers only the native side ⇒ an asymmetry. This
 * file closes the Kotlin half: the log survives a restart and is shared from "About
 * the app". Stacktraces contain no secrets (audit: secrets do not leak into
 * logs).
 */
object CrashLog {
    private const val DIR = "logs"
    private const val FILE = "crash.log"
    private const val ROTATED = "crash.1.log"
    private const val MAX_BYTES = 256L * 1024

    /** The current log file (under filesDir — survives restarts, not visible to file managers). */
    fun logFile(context: Context): File =
        File(File(context.filesDir, DIR).apply { mkdirs() }, FILE)

    /**
     * Install the global uncaught handler. Called once from
     * [MinApp.onCreate]. Chains to the previous handler so as not to break
     * the system crash handling (the ANR / Play vitals dump remains).
     */
    fun install(context: Context) {
        val appContext = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching { append(appContext, thread, throwable) }
            previous?.uncaughtException(thread, throwable)
        }
    }

    /** Append a stacktrace block; rotate when [MAX_BYTES] is exceeded. */
    private fun append(context: Context, thread: Thread, throwable: Throwable) {
        val file = logFile(context)
        if (file.length() > MAX_BYTES) {
            runCatching {
                File(file.parentFile, ROTATED).delete()
                file.renameTo(File(file.parentFile, ROTATED))
            }
        }
        val trace = StringWriter().also { throwable.printStackTrace(PrintWriter(it)) }
        file.appendText(
            buildString {
                append("=== ts=").append(System.currentTimeMillis())
                append(" thread=").append(thread.name).append(" ===\n")
                append(trace).append('\n')
            },
        )
    }
}
