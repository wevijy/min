// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/**
 * `FFI-CONFIG-ERRORS-SWALLOWED`, Kotlin-половина варианта 3.
 *
 * Прибор — та же функция, которую зовёт экран. Вопрос не «компилируется ли»,
 * а «различает ли она ветки, которые различает Rust»: если все три `kind`
 * схлопнутся в одну формулировку, плашка появится, но подсказка будет не про
 * то, и пользователь пойдёт исправлять не тот файл.
 *
 * ⚠️ Список входов держится в паре с боевым различителем
 * `NodeApi::config_error_kind` (`crates/min-ffi/src/lib.rs`, разбор
 * `ConfigError` исчерпывающий). Строки берутся ровно те, что печатает Rust.
 */
class ConfigFallbackPolicyTest {

    /** Все три ветки, которые сегодня умеет отдать Rust. */
    private val fromRust = listOf("read", "malformed", "unsupported")

    @Test
    fun every_kind_rust_can_send_gets_its_own_reason() {
        val mapped = fromRust.map { configFallbackReason(it) }
        // Справка об исполнении: перебран весь список, а не первый элемент.
        assertEquals("рассмотрено веток", 3, mapped.size)
        assertEquals(
            "две ветки схлопнулись в одну формулировку",
            3,
            mapped.toSet().size,
        )
        assertEquals(ConfigFallbackReason.READ, configFallbackReason("read"))
        assertEquals(ConfigFallbackReason.MALFORMED, configFallbackReason("malformed"))
        assertEquals(ConfigFallbackReason.UNSUPPORTED, configFallbackReason("unsupported"))
    }

    /**
     * КОНТРОЛЬ: незнакомая ветка не имеет права стать «показывать нечего».
     * Новый вариант `ConfigError` в Rust появится раньше, чем строка здесь, и
     * тихое молчание вернуло бы ровно тот дефект, ради которого всё это.
     */
    @Test
    fun an_unknown_kind_still_shows_something() {
        assertEquals(ConfigFallbackReason.UNKNOWN, configFallbackReason("brand-new-branch"))
        assertEquals(ConfigFallbackReason.UNKNOWN, configFallbackReason(""))
    }

    /** Значение с чужой стороны шва приходит как есть — форму приводим сами. */
    @Test
    fun formatting_from_the_other_side_does_not_lose_the_branch() {
        assertEquals(ConfigFallbackReason.UNSUPPORTED, configFallbackReason(" Unsupported "))
        assertNotEquals(ConfigFallbackReason.UNKNOWN, configFallbackReason("MALFORMED"))
    }
}
