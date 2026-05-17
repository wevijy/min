package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * MSGR-NOTIFY: счётная логика «пропущено N». Honest boundary — Android-
 * постинг нотификации на эмуляторе без mesh-peer не воспроизвести;
 * детерминированный счётчик верифицируем здесь.
 */
class MissedTrackerTest {

    @Test
    fun starts_at_zero() {
        assertEquals(0, MissedTracker().total())
    }

    @Test
    fun record_increments_and_returns_new_total() {
        val t = MissedTracker()
        assertEquals(1, t.record())
        assertEquals(2, t.record())
        assertEquals(3, t.record())
        assertEquals(3, t.total())
    }

    @Test
    fun reset_zeroes_then_counts_fresh() {
        val t = MissedTracker()
        t.record()
        t.record()
        t.reset()
        assertEquals(0, t.total())
        assertEquals(1, t.record()) // после возврата в фон считаем заново
    }

    @Test
    fun reset_is_idempotent() {
        val t = MissedTracker()
        t.reset()
        t.reset()
        assertEquals(0, t.total())
    }
}
