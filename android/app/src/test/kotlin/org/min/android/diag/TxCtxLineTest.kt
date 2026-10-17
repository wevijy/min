// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.min_ffi.CtxTxCount
import uniffi.min_ffi.NodeMetrics

/** TASK-387: the per-mechanism send counters in the bug-report header. */
class TxCtxLineTest {
    private fun metrics(vararg ctx: CtxTxCount) =
        NodeMetrics(0uL, 0uL, 0uL, 0uL, 0uL, ctx.toList())

    @Test
    fun each_mechanism_is_frames_bytes_copies() {
        val line = DiagJournal.txCtxLine(
            metrics(
                CtxTxCount("announce", 2uL, 900uL, 4uL),
                CtxTxCount("ratchet", 12uL, 4321uL, 12uL),
            ),
        )
        assertEquals("tx_ctx announce=2/900/4 ratchet=12/4321/12", line)
    }

    @Test
    fun nothing_sent_says_so() {
        assertEquals("tx_ctx none", DiagJournal.txCtxLine(metrics()))
    }
}
