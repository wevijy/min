// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.delay
import org.min.android.R

/** The unit an [Age] is said in. */
internal enum class AgeUnit { MIN, HOUR, DAY }

/** TASK-691: how long ago, rounded down to the largest whole unit. */
internal data class Age(val count: Long, val unit: AgeUnit)

private const val MINUTE_MS = 60_000L
private const val HOUR_MS = 60 * MINUTE_MS
private const val DAY_MS = 24 * HOUR_MS

/**
 * TASK-691: [ms] as the age the chat says it — "5 min", "2 h", "1 d".
 * Under a minute reads one minute: "0 min" says nothing, and "just now"
 * beside "on contact" would read as "on contact now". A clock that ran
 * backwards gives no negative age.
 */
internal fun ageOf(ms: Long): Age {
    val age = ms.coerceAtLeast(0L)
    return when {
        age >= DAY_MS -> Age(age / DAY_MS, AgeUnit.DAY)
        age >= HOUR_MS -> Age(age / HOUR_MS, AgeUnit.HOUR)
        else -> Age((age / MINUTE_MS).coerceAtLeast(1L), AgeUnit.MIN)
    }
}

/** The words of [age], short units as the design page has them. */
@Composable
internal fun ageText(age: Age): String = stringResource(
    when (age.unit) {
        AgeUnit.MIN -> R.string.chat_age_min
        AgeUnit.HOUR -> R.string.chat_age_hour
        AgeUnit.DAY -> R.string.chat_age_day
    },
    age.count,
)

/** The wall clock, moved on once a minute: ages on screen keep up without a frame per second. */
@Composable
internal fun rememberMinuteClock(): Long {
    val now by produceState(System.currentTimeMillis()) {
        while (true) {
            delay(MINUTE_MS)
            value = System.currentTimeMillis()
        }
    }
    return now
}
