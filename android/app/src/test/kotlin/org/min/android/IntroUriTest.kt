// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ONBOARD-1: носитель визитки — ссылка `min://intro?c=<base64url>`.
 * Чистая логика, plain JVM: [IntroUri] намеренно не трогает `android.*`.
 *
 * Что здесь сторожится и почему именно так:
 *  - **round-trip на корпусе**, а не на одном золотом векторе. Один вектор
 *    ловит опечатку в алфавите и не ловит ошибку на границе паддинга —
 *    у base64 период 3 байта, поэтому корпус идёт по длинам подряд.
 *  - **отказ на подменённом алфавите**: обычный base64 (`+`/`/`) не должен
 *    доезжать до верификатора молча.
 *  - **дубль `c`** — отказ, а не «побеждает первый».
 * Формат самой визитки (магия, версия, подписи) здесь НЕ проверяется: его
 * владелец — `bind_verified_intro_card` в Rust, и второй владелец ему не нужен.
 */
class IntroUriTest {

    /** Детерминированная «визитка» нужной длины — содержимое роли не играет. */
    private fun card(n: Int): ByteArray = ByteArray(n) { (it * 31 + 7).toByte() }

    @Test
    fun round_trip_over_a_corpus_of_lengths() {
        // 1..64 закрывает все три остатка по модулю 3 многократно; 7058 и 7122
        // — реальные границы визитки (INTRO_CARD_FIXED_LEN и она же + имя).
        val lengths = (1..64).toList() + listOf(1963, 5003, 7058, 7122)
        var checked = 0
        for (n in lengths) {
            val original = card(n)
            val back = IntroUri.parse(IntroUri.build(original))
            assertNotNull("длина $n не разобралась", back)
            assertArrayEquals("длина $n разъехалась", original, back)
            checked++
        }
        // Справка об исполнении: рука утверждает, что ПРОШЛА все длины.
        assertEquals(68, checked)
    }

    @Test
    fun built_link_has_the_family_shape_and_needs_no_escaping() {
        val link = IntroUri.build(card(7058))
        assertTrue(link.startsWith("min://intro?c="))
        val payload = link.removePrefix("min://intro?c=")
        // Алфавит base64url целиком легален в query ⇒ ни одного `%`, `+`, `/`
        // или `=`; если это перестанет быть правдой, ссылка начнёт разбухать
        // вторично при percent-encoding.
        assertTrue(payload.all { it.isLetterOrDigit() || it == '-' || it == '_' })
        // Порядок величины ссылки — тот, ради которого QR отвергнут.
        assertEquals(9411, payload.length)
    }

    @Test
    fun standard_base64_alphabet_is_rejected() {
        // Подбираем вход, где стандартный алфавит реально даёт `+` или `/`.
        val raw = ByteArray(300) { (it * 17 + 251).toByte() }
        val std = Base64.getEncoder().withoutPadding().encodeToString(raw)
        assertTrue("нужен вход с + или /", std.any { it == '+' || it == '/' })
        assertNull(IntroUri.parse("min://intro?c=$std"))
    }

    @Test
    fun duplicate_payload_param_is_rejected() {
        val one = Base64.getUrlEncoder().withoutPadding().encodeToString(card(32))
        val two = Base64.getUrlEncoder().withoutPadding().encodeToString(card(48))
        assertNull(IntroUri.parse("min://intro?c=$one&c=$two"))
    }

    @Test
    fun wrong_scheme_or_authority_is_rejected() {
        val ok = Base64.getUrlEncoder().withoutPadding().encodeToString(card(32))
        assertNotNull(IntroUri.parse("min://intro?c=$ok"))
        assertNull(IntroUri.parse("min://contact?c=$ok"))
        assertNull(IntroUri.parse("https://intro?c=$ok"))
        assertNull(IntroUri.parse("min://?c=$ok"))
    }

    @Test
    fun missing_empty_or_garbage_payload_is_rejected() {
        assertNull(IntroUri.parse("min://intro"))
        assertNull(IntroUri.parse("min://intro?c="))
        assertNull(IntroUri.parse("min://intro?other=abcd"))
        assertNull(IntroUri.parse("min://intro?c=не-base64url"))
        assertNull(IntroUri.parse(""))
        assertNull(IntroUri.parse("   "))
    }

    @Test
    fun surrounding_whitespace_survives_a_paste() {
        val original = card(128)
        val link = IntroUri.build(original)
        assertArrayEquals(original, IntroUri.parse("  \n$link\t "))
    }

    @Test
    fun unknown_extra_params_do_not_break_forward_compat() {
        val original = card(64)
        val link = IntroUri.build(original) + "&future=whatever"
        assertArrayEquals(original, IntroUri.parse(link))
    }
}
