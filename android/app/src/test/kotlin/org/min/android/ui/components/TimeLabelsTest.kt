// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.provider.Settings
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.util.Date
import java.util.TimeZone

/**
 * TASK-190: time labels were a fixed "HH:mm", so a phone set to 12-hour
 * time still showed 24-hour stamps, and dates never named the year. They
 * now follow the phone's setting and add the year once it is not this one.
 */
@RunWith(RobolectricTestRunner::class)
class TimeLabelsTest {

    private val app = RuntimeEnvironment.getApplication()
    private val zone = TimeZone.getDefault()

    // 2026-09-29 13:05 UTC and 2025-03-14 13:05 UTC.
    private val thisYear = 1_790_687_100_000L
    private val lastYear = 1_741_957_500_000L

    @Before
    fun utc() = TimeZone.setDefault(TimeZone.getTimeZone("UTC"))

    @After
    fun restore() = TimeZone.setDefault(zone)

    private fun clockSetting(value: String) {
        Settings.System.putString(app.contentResolver, Settings.System.TIME_12_24, value)
    }

    @Test
    fun the_clock_follows_the_phone_12_or_24_hour_setting() {
        clockSetting("24")
        assertEquals("13:05", clockFormat(app).format(Date(thisYear)))
        clockSetting("12")
        val twelve = clockFormat(app).format(Date(thisYear))
        assertTrue("12-hour clock expected, got '$twelve'", twelve.startsWith("1:05"))
    }

    @Test
    fun a_date_names_the_year_only_when_it_is_not_this_one() {
        val now = thisYear + 60_000L
        assertFalse(shortDate(app, thisYear, now).contains("2026"))
        assertTrue(shortDate(app, lastYear, now).contains("2025"))
        assertTrue(longDate(app, lastYear, now).contains("2025"))
    }

    @Test
    fun a_row_stamp_is_the_time_today_and_the_date_otherwise() {
        clockSetting("24")
        val clock = clockFormat(app)
        assertEquals("13:05", rowStamp(app, clock, thisYear, thisYear + 60_000L))
        assertEquals(shortDate(app, lastYear, thisYear), rowStamp(app, clock, lastYear, thisYear))
        assertTrue(sameDay(thisYear, thisYear + 60_000L))
        assertFalse(sameDay(thisYear, thisYear + 86_400_000L))
    }
}
