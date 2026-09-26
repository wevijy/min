// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.Context
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter

/**
 * PROD-OBS-CRASH: ловит необработанные исключения Kotlin и дописывает
 * stacktrace в ротируемый файл `filesDir/logs/crash.log`, затем делегирует
 * прежнему default-handler'у (системный диалог/рестарт сохраняются).
 *
 * Зачем: в release-сборке Timber дерево не сажается (privacy — ноль логов
 * в logcat), поэтому Kotlin-краши в проде недиагностируемы. Rust logcat-мост
 * (`paranoid_android`) покрывает только нативную сторону ⇒ асимметрия. Этот
 * файл закрывает Kotlin-половину: лог переживает рестарт и шарится из «О
 * приложении». Stacktrace'ы секретов не содержат (аудит: секреты в логи не
 * текут).
 */
object CrashLog {
    private const val DIR = "logs"
    private const val FILE = "crash.log"
    private const val ROTATED = "crash.1.log"
    private const val MAX_BYTES = 256L * 1024

    /** Файл текущего лога (под filesDir — переживает рестарт, не виден file-manager'ам). */
    fun logFile(context: Context): File =
        File(File(context.filesDir, DIR).apply { mkdirs() }, FILE)

    /**
     * Установить глобальный uncaught-handler. Зовётся однажды из
     * [MinApp.onCreate]. Цепляется к прежнему handler'у, чтобы не сломать
     * системную обработку краша (дамп ANR/Play-vitals остаётся).
     */
    fun install(context: Context) {
        val appContext = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching { append(appContext, thread, throwable) }
            previous?.uncaughtException(thread, throwable)
        }
    }

    /** Дописать блок stacktrace; ротация при превышении [MAX_BYTES]. */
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
