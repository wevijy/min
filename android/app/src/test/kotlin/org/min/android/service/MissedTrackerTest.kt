// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * MSGR-NOTIFY N3: per-sender счётная логика «пропущено N от кого».
 * Honest boundary — Android-постинг нотификации на эмуляторе без
 * mesh-peer не воспроизвести; детерминированный счётчик верифицируем
 * здесь.
 */
class MissedTrackerTest {

    @Test
    fun starts_at_zero() {
        val t = MissedTracker()
        assertEquals(0, t.total())
        assertTrue(t.bySender().isEmpty())
    }

    @Test
    fun record_accumulates_per_sender_and_sums_total() {
        val t = MissedTracker()
        t.record("alice")
        t.record("alice")
        t.record("bob")
        assertEquals(3, t.total())
        assertEquals(mapOf("alice" to 2, "bob" to 1), t.bySender())
    }

    @Test
    fun bysender_preserves_first_seen_order() {
        val t = MissedTracker()
        t.record("bob")
        t.record("alice")
        t.record("bob")
        // Порядок строк InboxStyle стабилен = порядок первого появления.
        assertEquals(listOf("bob", "alice"), t.bySender().keys.toList())
    }

    @Test
    fun reset_clears_then_counts_fresh() {
        val t = MissedTracker()
        t.record("alice")
        t.record("bob")
        t.reset()
        assertEquals(0, t.total())
        assertTrue(t.bySender().isEmpty())
        t.record("carol") // после возврата в фон считаем заново
        assertEquals(1, t.total())
        assertEquals(mapOf("carol" to 1), t.bySender())
    }

    @Test
    fun reset_is_idempotent() {
        val t = MissedTracker()
        t.reset()
        t.reset()
        assertEquals(0, t.total())
    }

    @Test
    fun bysender_returns_snapshot_unaffected_by_later_record() {
        val t = MissedTracker()
        t.record("alice")
        val snap = t.bySender()
        t.record("alice")
        t.record("bob")
        // Снимок не должен «жить» (конкурентная запись из event-loop
        // во время построения нотификации не должна корраптить отрисовку).
        assertEquals(mapOf("alice" to 1), snap)
    }
}
