// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import android.util.Log
import java.io.PrintWriter
import java.io.StringWriter
import timber.log.Timber

/**
 * TASK-361: the Kotlin half of the bug-report journal. Planted in every
 * build; it writes nothing to logcat.
 *
 * A Timber call is `template` + `args`, and only the template is code: an
 * argument that is not a number, a boolean, an enum (by its `name`, which is
 * code too), a [PseudonymHex] or `null` becomes [HIDDEN_ARG] before the template is filled. A throwable adds its class name, never its message —
 * an exception message is free text and can carry an address or a name.
 * The line then goes to [sink] (the Rust journal), which scrubs it once more
 * and replaces identifiers with pseudonyms.
 *
 * A Kotlin string template (`"… $name"`) is filled before Timber sees it, so
 * it reaches the journal as text; `TimberTemplatePolicyTest` names every
 * such call.
 */
class DiagTree(private val sink: (level: Char, tag: String, text: String) -> Unit) : Timber.Tree() {

    override fun isLoggable(tag: String?, priority: Int): Boolean = priority >= Log.INFO

    override fun formatMessage(message: String, args: Array<out Any?>): String =
        safeFormat(message, args)

    override fun log(priority: Int, tag: String?, message: String, t: Throwable?) {
        // Timber appends the stack trace of `t` to the message; it goes.
        val text = if (t == null) message else message.removeSuffix(stackTraceOf(t)).trimEnd('\n')
        val line = if (t == null) text else "$text [${t.javaClass.name.substringAfterLast('.')}]"
        sink(levelOf(priority), tag ?: APP_TAG, line.trim())
    }

    companion object {
        /** What a hidden argument reads as. */
        const val HIDDEN_ARG = "<arg>"

        /** Target of the app's lines when the call names no tag. */
        const val APP_TAG = "app"

        /**
         * [template] filled with the numbers, booleans, enum names and nulls
         * of [args] only. TASK-464: an enum's `toString` may be overridden,
         * so its `name` is taken.
         */
        fun safeFormat(template: String, args: Array<out Any?>): String {
            val kept = args.map {
                when (it) {
                    null, is Number, is Boolean -> it
                    is Enum<*> -> it.name
                    // TASK-461: a hex run the Rust scrub turns into a pseudonym.
                    is PseudonymHex -> it.toString()
                    else -> HIDDEN_ARG
                }
            }
            return runCatching { template.format(*kept.toTypedArray()) }.getOrDefault(template)
        }

        private fun levelOf(priority: Int): Char = when {
            priority >= Log.ERROR -> 'E'
            priority >= Log.WARN -> 'W'
            else -> 'I'
        }

        /** The text Timber appends for [t], built the way Timber builds it. */
        private fun stackTraceOf(t: Throwable): String {
            val sw = StringWriter(256)
            val pw = PrintWriter(sw, false)
            t.printStackTrace(pw)
            pw.flush()
            return sw.toString()
        }
    }
}
