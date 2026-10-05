// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Замер единицы 14: три руки одной сцены. Сцена — человек набирает текст,
 * пять нажатий за 12 секунд, тот же debounce (5 с), что в приложении.
 * Считаем, сколько маркеров ушло бы наружу и виден ли чужой индикатор.
 */
class TypingPolicyTest {

    private val debounce = 5_000L

    /** Пять нажатий на 0, 1, 6, 7 и 12-й секунде. */
    private val keystrokes = listOf(0L, 1_000L, 6_000L, 7_000L, 12_000L)

    private fun markersSent(enabled: Boolean): Int {
        var last = -debounce // «ни разу не отправляли»
        var sent = 0
        for (t in keystrokes) {
            if (typingMarkerLeaves(enabled, t, last, debounce)) {
                last = t
                sent++
            }
        }
        return sent
    }

    /** РУКА «ДО»: тумблера нет — маркер уходит всегда, ограничен лишь debounce. */
    @Test
    fun arm_before_markers_leave_on_every_debounce_window() {
        assertEquals(3, markersSent(enabled = true))
        assertTrue(peerTypingVisible(enabled = true, peerIsTyping = true, peerBlocked = false))
    }

    /** РУКА «ПОСЛЕ»: тумблер выключен — та же сцена, наружу ноль. */
    @Test
    fun arm_after_switch_off_sends_nothing_and_shows_nothing() {
        assertEquals(0, markersSent(enabled = false))
        assertFalse(
            "выключенный тумблер взаимный: чужой индикатор тоже не показываем",
            peerTypingVisible(enabled = false, peerIsTyping = true, peerBlocked = false),
        )
    }

    /** КОНТРОЛЬ: включённый тумблер не изменил прежнее поведение debounce. */
    @Test
    fun control_switch_on_keeps_the_old_debounce() {
        assertFalse("второе нажатие в том же окне маркер не шлёт",
            typingMarkerLeaves(enabled = true, nowMs = 1_000L, lastSentMs = 0L, debounceMs = debounce))
        assertTrue("нажатие за окном — шлёт",
            typingMarkerLeaves(enabled = true, nowMs = 5_000L, lastSentMs = 0L, debounceMs = debounce))
        assertFalse("никто не печатает — показывать нечего",
            peerTypingVisible(enabled = true, peerIsTyping = false, peerBlocked = false))
    }

    /**
     * TASK-213 (AUDIT-3): маркер от заблокированного доходил до шапки чата —
     * его сообщения UI отбрасывает (MSGR-BLOCK), а «печатает…» показывал.
     */
    @Test
    fun a_blocked_peer_is_never_shown_typing() {
        assertFalse(
            "заблокированный не «печатает»: его трафик в UI не доходит",
            peerTypingVisible(enabled = true, peerIsTyping = true, peerBlocked = true),
        )
        // Контроль: тот же маркер от незаблокированного виден.
        assertTrue(peerTypingVisible(enabled = true, peerIsTyping = true, peerBlocked = false))
    }
}
