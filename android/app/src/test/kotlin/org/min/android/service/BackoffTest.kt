// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A regression net for the watchdog backoff ([MinService.backoffDelayMs]) — the most
 * risky new code of M3. It checks the exponent, the ceiling and the monotonicity.
 */
class BackoffTest {

    @Test
    fun first_attempt_is_one_second() {
        assertEquals(1_000L, MinService.backoffDelayMs(1))
    }

    @Test
    fun grows_exponentially_until_cap() {
        assertEquals(2_000L, MinService.backoffDelayMs(2))
        assertEquals(4_000L, MinService.backoffDelayMs(3))
        assertEquals(8_000L, MinService.backoffDelayMs(4))
        assertEquals(16_000L, MinService.backoffDelayMs(5))
    }

    @Test
    fun caps_at_sixty_seconds() {
        // 1000<<6 = 64000 → the ceiling 60000; it does not grow further.
        assertEquals(60_000L, MinService.backoffDelayMs(7))
        assertEquals(60_000L, MinService.backoffDelayMs(20))
    }

    @Test
    fun is_monotonic_non_decreasing() {
        var prev = 0L
        for (attempt in 1..30) {
            val cur = MinService.backoffDelayMs(attempt)
            assertTrue("attempt=$attempt: $cur < $prev", cur >= prev)
            prev = cur
        }
    }
}
