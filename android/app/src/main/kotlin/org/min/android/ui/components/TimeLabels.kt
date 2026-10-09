// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.content.Context
import android.text.format.DateFormat
import android.text.format.DateUtils
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import java.util.Calendar
import java.util.Date

/*
 * TASK-190: one owner for time and date labels. They follow the phone's
 * 12/24-hour setting and locale (a fixed "HH:mm" ignored the first), name the
 * year once it is not the current one, and a list shares one formatter
 * instead of building a SimpleDateFormat per row.
 */

/** Clock time ("13:05" or "1:05 PM") as the phone is set to show it. */
internal fun clockFormat(context: Context): java.text.DateFormat = DateFormat.getTimeFormat(context)

/** [clockFormat] kept for the composition; rebuilt when the configuration changes. */
@Composable
internal fun rememberClockFormat(): java.text.DateFormat {
    val context = LocalContext.current
    val configuration = LocalConfiguration.current
    return remember(context, configuration) { clockFormat(context) }
}

/**
 * Clock time of [ms] for the composition. One call keeps the caller light —
 * `Bubble` sits close to the register ceiling (`check-compose-registers.py`).
 */
@Composable
internal fun rememberClockTime(ms: Long): String {
    val clock = rememberClockFormat()
    return remember(ms, clock) { clock.format(Date(ms)) }
}

/** Whether two epoch-ms instants fall on one calendar day in the local zone. */
internal fun sameDay(a: Long, b: Long): Boolean {
    val ca = Calendar.getInstance().apply { timeInMillis = a }
    val cb = Calendar.getInstance().apply { timeInMillis = b }
    return ca.get(Calendar.YEAR) == cb.get(Calendar.YEAR) &&
        ca.get(Calendar.DAY_OF_YEAR) == cb.get(Calendar.DAY_OF_YEAR)
}

private fun sameYear(a: Long, b: Long): Boolean {
    val ca = Calendar.getInstance().apply { timeInMillis = a }
    val cb = Calendar.getInstance().apply { timeInMillis = b }
    return ca.get(Calendar.YEAR) == cb.get(Calendar.YEAR)
}

private fun yearFlag(ms: Long, nowMs: Long): Int =
    if (sameYear(ms, nowMs)) DateUtils.FORMAT_NO_YEAR else DateUtils.FORMAT_SHOW_YEAR

/** Numeric date in the locale's order ("29.09", "29.09.2025"). */
internal fun shortDate(context: Context, ms: Long, nowMs: Long): String =
    DateUtils.formatDateTime(
        context,
        ms,
        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_NUMERIC_DATE or yearFlag(ms, nowMs),
    )

/** Spelled-out date (e.g. "29" + the genitive month name, and with the year "29 <month> 2025"). */
internal fun longDate(context: Context, ms: Long, nowMs: Long): String =
    DateUtils.formatDateTime(context, ms, DateUtils.FORMAT_SHOW_DATE or yearFlag(ms, nowMs))

/** Numeric date and clock time ("29.09, 13:05") for a search hit. */
internal fun dateAndTime(context: Context, ms: Long, nowMs: Long): String =
    DateUtils.formatDateTime(
        context,
        ms,
        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_NUMERIC_DATE or
            DateUtils.FORMAT_SHOW_TIME or yearFlag(ms, nowMs),
    )

/** Clock time today, the date otherwise — the right-hand stamp of a list row. */
internal fun rowStamp(context: Context, clock: java.text.DateFormat, ms: Long, nowMs: Long): String =
    if (sameDay(ms, nowMs)) clock.format(Date(ms)) else shortDate(context, ms, nowMs)
