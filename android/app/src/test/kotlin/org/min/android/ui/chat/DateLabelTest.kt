// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import java.util.Calendar
import java.util.TimeZone
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * TASK-515 (5): "Yesterday" is the calendar day before today. Taken as
 * "24 hours ago" it is wrong for an hour on the days the clocks change.
 */
class DateLabelTest {

    private lateinit var saved: TimeZone

    @Before
    fun berlin() {
        saved = TimeZone.getDefault()
        TimeZone.setDefault(TimeZone.getTimeZone("Europe/Berlin"))
    }

    @After
    fun restore() {
        TimeZone.setDefault(saved)
    }

    private fun at(month: Int, day: Int, hour: Int, minute: Int): Long =
        Calendar.getInstance().apply {
            clear()
            set(2026, month, day, hour, minute)
        }.timeInMillis

    @Test
    fun yesterday_is_the_calendar_day_before_across_dst() {
        // 2026-03-29 is 23 hours long in Berlin (the clocks go forward).
        val springNow = at(Calendar.MARCH, 30, 0, 30)
        assertTrue("noon of the 29th is yesterday", isYesterday(at(Calendar.MARCH, 29, 12, 0), springNow))
        assertFalse("late on the 28th is not", isYesterday(at(Calendar.MARCH, 28, 23, 45), springNow))
        // 2026-10-25 is 25 hours long (the clocks go back).
        val autumnNow = at(Calendar.OCTOBER, 25, 23, 30)
        assertTrue("noon of the 24th is yesterday", isYesterday(at(Calendar.OCTOBER, 24, 12, 0), autumnNow))
        assertFalse("early on the 25th is today", isYesterday(at(Calendar.OCTOBER, 25, 0, 15), autumnNow))
        // Control: an ordinary day.
        val plain = at(Calendar.JUNE, 10, 9, 0)
        assertTrue(isYesterday(at(Calendar.JUNE, 9, 23, 59), plain))
        assertFalse(isYesterday(at(Calendar.JUNE, 8, 23, 59), plain))
    }
}
