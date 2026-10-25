// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

/**
 * TASK-361: a periodic journal line (the node counters) is written only when
 * it changed, so an idle phone does not fill the journal with copies.
 */
class DiagLineGate {
    private var last: String? = null

    /** Whether [line] goes to the journal, which is in its [generation]. */
    @Suppress("UNUSED_PARAMETER")
    fun pass(line: String, generation: Long): Boolean {
        if (line == last) return false
        last = line
        return true
    }
}
