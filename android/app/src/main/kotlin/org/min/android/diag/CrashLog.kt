// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import android.content.Context
import java.io.File

/**
 * PROD-OBS-CRASH: catches unhandled Kotlin exceptions, records them in the
 * bug-report journal ([DiagJournal.crash]), then delegates to the previous
 * default handler (the system dialog / restart are preserved).
 *
 * TASK-361: the crash used to go to its own `filesDir/logs/crash.log`, with
 * the wall-clock time and the exception messages — free text the journal
 * rules keep out. The journal takes class names and frames only; the old
 * files are deleted once at start.
 */
object CrashLog {
    private const val DIR = "logs"
    private val LEGACY = listOf("crash.log", "crash.1.log")

    /**
     * Install the global uncaught handler. Called once from
     * [MinApp.onCreate]. Chains to the previous handler so as not to break
     * the system crash handling (the ANR / Play vitals dump remains).
     */
    fun install(context: Context) {
        val dir = File(context.applicationContext.filesDir, DIR)
        LEGACY.forEach { runCatching { File(dir, it).delete() } }
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching { DiagJournal.crash(thread, throwable) }
            previous?.uncaughtException(thread, throwable)
        }
    }
}
