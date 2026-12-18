// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-464: the report header says what time its journal covers and from
 * when the counters count. The journal's text is lines only; a line that is
 * not an offset (a wrapped crash frame) does not move the span.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ReportHeaderTest {

    private val prefs = RuntimeEnvironment.getApplication()
        .getSharedPreferences("report-header-test", Context.MODE_PRIVATE)

    @Test
    fun the_header_names_the_span_the_report_point_and_the_uptime() {
        prefs.edit().putLong(DiagJournal.KEY_EPOCH, System.currentTimeMillis() - 10_000).commit()
        val journal = "120 I min_diag: journal started\n  at frame\n9800 I app: kept\n"
        val header = DiagJournal.header(prefs, "metrics rx=0", journal = journal, uptimeMs = 4242)
        assertTrue(header, header.contains("journal span: 120..9800 ms, 2 lines; report at "))
        assertTrue(header, header.contains("process uptime: 4242 ms; the counters below count from the process start\n"))
        assertTrue(header, header.endsWith("metrics rx=0\n"))
    }

    /** TASK-834: the read setting is in the header, the line absent when not given. */
    @Test
    fun the_header_says_whether_read_receipts_are_on() {
        assertTrue(DiagJournal.header(prefs, null, readReceipts = true).contains("read receipts: on\n"))
        assertTrue(DiagJournal.header(prefs, null, readReceipts = false).contains("read receipts: off\n"))
        assertTrue(!DiagJournal.header(prefs, null).contains("read receipts:"))
    }

    @Test
    fun an_empty_journal_has_no_span() {
        val header = DiagJournal.header(prefs, null)
        assertTrue(header, header.contains("journal span: no lines; report at - ms\n"))
        assertEquals(listOf(5L, 7L), DiagJournal.lineOffsets("5 a\nx\n7 b"))
    }
}
