package org.min.android

import java.io.File

/**
 * Запись `config.toml`, который читает Rust-FFI (`min-node::Config::
 * load_or_default`) при каждом `start_*`. Путь = `<filesDir>/config.toml`
 * (тот же, что `NodeApi(filesDir.absolutePath)`).
 *
 * Шаг 4.5 Phase 5: пользователь задаёт propagation-ноду → пишем
 * `[propagation] node_dest_hex`. Единица 10: тоггл «передавать чужие
 * сообщения» → `[transport] mode`. Остальные секции опциональны
 * (`#[serde(default)]` на Rust-стороне) → минимальный TOML корректен.
 * Полный rebuild файла из текущих настроек покрывает и установку, и
 * очистку (ничего не задано → пустой файл → Rust defaults).
 *
 * [toml] — чистая (unit-тестируемая без Android); [write] — I/O-обёртка.
 */
object NodeConfig {

    const val FILE_NAME = "config.toml"

    /**
     * Собрать содержимое `config.toml` из текущих настроек.
     *
     * Файл перезаписывается ЦЕЛИКОМ, поэтому все настройки, которые в нём
     * живут, обязаны приходить сюда одним вызовом: параметр добавляется в
     * сигнатуру, а не читается из prefs внутри — иначе очередной вызов с
     * одной настройкой молча стёр бы соседнюю (компилятор перечисляет
     * места вызова, вместо того чтобы это ловил пользователь).
     *
     * Выключенный релей — ОТСУТСТВИЕ секции `[transport]`, а не `mode =
     * "off"`: Rust-дефолт и так `Off`, и пустой файл обязан означать ровно
     * «все дефолты». Точный текст заморожен с обеих сторон, см.
     * [NodeConfigTest.toml_matches_rust_contract] и Rust-тест
     * `config::tests::android_writer_toml_parses`.
     */
    fun toml(propagationNodeHex: String?, relayForwarding: Boolean): String {
        val hex = propagationNodeHex?.trim().orEmpty()
        return buildString {
            // hex — публичный destination-hash (не секрет). Rust `node_dest()`
            // defensive: невалидный/неверная длина → None (propagation off).
            // Кавычки безопасны: hex ∈ [0-9a-fA-F], экранирование не требуется.
            if (hex.isNotEmpty()) {
                appendLine("[propagation]")
                appendLine("node_dest_hex = \"$hex\"")
            }
            if (relayForwarding) {
                if (isNotEmpty()) appendLine()
                appendLine("[transport]")
                appendLine("mode = \"on\"")
            }
        }
    }

    /** Перезаписать `<filesDir>/config.toml` из настроек (idempotent). */
    fun write(filesDir: File, propagationNodeHex: String?, relayForwarding: Boolean) {
        File(filesDir, FILE_NAME).writeText(toml(propagationNodeHex, relayForwarding))
    }

    /**
     * Валиден ли hex destination-hash ноды: ровно [AddressWidth.HEX_CHARS]
     * hex-символов. Для UX-валидации поля (Rust `node_dest()` defensive, но
     * молчаливый None при опечатке = плохой UX). Пустую строку валидатор НЕ
     * принимает — «очистка» проверяется отдельно вызывающим
     * (`blank || isValidNodeHex`).
     *
     * WIDTH-DRIFT S1: здесь стояло `== 32` (16 байт) — после расширения
     * адреса до 24 байт узел нельзя было добавить вручную вообще.
     */
    fun isValidNodeHex(s: String): Boolean {
        val t = s.trim()
        return t.length == AddressWidth.HEX_CHARS &&
            t.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }
}
