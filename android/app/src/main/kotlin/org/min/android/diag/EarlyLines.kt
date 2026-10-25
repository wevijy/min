// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

/**
 * TASK-464 bug 3: the journal starts off the main thread (Keystore and file
 * I/O), and the service it should record starts meanwhile; lines logged
 * before it was open were lost ("MinService created" missing in 3 of 5 cold
 * starts on the emulator). Lines before [open] wait here, in order, and go
 * to [write] when it opens; past [max] they are counted, and the count is
 * written after them.
 */
class EarlyLines(private val max: Int, private val write: (level: Char, tag: String, text: String) -> Unit) {
    private val waiting = ArrayDeque<Triple<Char, String, String>>()
    private var dropped = 0
    private var opened = false

    /** A line: written now if open, otherwise kept for [open]. */
    fun note(level: Char, tag: String, text: String) {
        synchronized(this) {
            when {
                opened -> write(level, tag, text)
                waiting.size < max -> waiting.addLast(Triple(level, tag, text))
                else -> dropped++
            }
        }
    }

    /** The journal is open: what waited goes first, in order. */
    fun open() {
        synchronized(this) { drain() }
    }

    private fun drain() {
        if (opened) return
        opened = true
        while (waiting.isNotEmpty()) {
            val (level, tag, text) = waiting.removeFirst()
            write(level, tag, text)
        }
        if (dropped > 0) write('W', TAG, "early lines dropped: %d".format(dropped))
        dropped = 0
    }

    companion object {
        const val TAG = "min_diag"
    }
}
