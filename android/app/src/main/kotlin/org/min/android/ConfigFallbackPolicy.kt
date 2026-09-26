// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * `FFI-CONFIG-ERRORS-SWALLOWED`: как показать «узел работает, но не на ваших
 * настройках».
 *
 * Решение автора 2026-09-01 — вариант 3, «сказать в интерфейсе»: fail-closed
 * отвергнут («отказ запускаться вовсе — может быть неправильным фиксом, и люди
 * будут ждать релиз»), поэтому узел стартует ВСЕГДА, а несовпадение просьбы с
 * действительностью обязано быть видно. До этого факт уходил в `warn!` в
 * logcat, то есть разработчику и никому больше.
 *
 * Rust отдаёт машинный различитель (`ConfigFallback.kind`, те же три ветки
 * `min_node::config::ConfigError`); формулировка — здесь. Разбор чистой
 * функцией, а не внутри `@Composable`: гейт внутри composable нечем измерить
 * (тот же довод, что у [saveOutOfChatAllowed]).
 */
enum class ConfigFallbackReason {
    /** Файл есть, но не прочитался: права, битый носитель, не-UTF-8. */
    READ,

    /** TOML не лёг на схему — опечатка. Лечится правкой буквы. */
    MALFORMED,

    /** Файл разобран, опечаток нет — просит того, чего узел не умеет. */
    UNSUPPORTED,

    /**
     * Rust назвал ветку, которой здесь ещё нет.
     *
     * Ветка обязана существовать и обязана показывать плашку: новый вариант
     * `ConfigError` иначе уехал бы в «ничего не показываем», и регресс был бы
     * ровно тем же самым — тихо не тот конфиг.
     */
    UNKNOWN,
}

/**
 * Разобрать `kind` из FFI. Регистр и пробелы приводятся — значение приходит с
 * чужой стороны шва, и подстраиваться под её форматирование дешевле, чем
 * ловить пустую плашку.
 */
fun configFallbackReason(kind: String): ConfigFallbackReason =
    when (kind.trim().lowercase()) {
        "read" -> ConfigFallbackReason.READ
        "malformed" -> ConfigFallbackReason.MALFORMED
        "unsupported" -> ConfigFallbackReason.UNSUPPORTED
        else -> ConfigFallbackReason.UNKNOWN
    }
