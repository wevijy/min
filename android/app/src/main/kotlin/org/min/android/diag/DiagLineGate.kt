// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

/**
 * TASK-361: a periodic journal line (the node counters) is written only when
 * it changed, so an idle phone does not fill the journal with copies.
 *
 * TASK-464: a new journal ([DiagJournal.generation]) has none of the old
 * lines, so the first line after a rotation passes even when unchanged.
 */
class DiagLineGate {
    private var last: String? = null
    private var lastGeneration = -1L

    /** Whether [line] goes to the journal, which is in its [generation]. */
    fun pass(line: String, generation: Long): Boolean {
        if (line == last && generation == lastGeneration) return false
        last = line
        lastGeneration = generation
        return true
    }
}
