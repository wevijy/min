// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Шаг 4.5 Phase 5 → META-1: `config.toml` writer для Rust-FFI (только релей).
 * Чистая логика — без Android-зависимостей (plain JVM).
 *
 * WIDTH-DRIFT S2: адреса ноды строятся из [AddressWidth] через [addrHex] —
 * литерал старой ширины держал `isValidNodeHex` зелёным, пока узел вообще
 * нельзя было добавить вручную.
 */
class NodeConfigTest {

    /**
     * META-1: хеш узла доставки в открытый файл не пишется — он идёт в ядро
     * через FFI. Прежняя сигнатура `toml(hex, relay)` писала его
     * `[propagation] node_dest_hex`; секции больше нет ни при каком вводе.
     */
    @Test
    fun propagation_hash_is_never_written() {
        assertFalse(NodeConfig.toml(relayForwarding = true).contains("propagation"))
        assertFalse(NodeConfig.toml(relayForwarding = false).contains("propagation"))
    }

    /**
     * Единица 10, кросс-язычный контракт. Заморожен ТОЧНЫЙ текст: его парсит
     * Rust (`min-node::config::tests::android_writer_toml_parses` держит те же
     * литералы). Проверка `contains` здесь не годится — расхождение формата
     * (лишний пробел, другой регистр значения, потерянный перевод строки)
     * уводит настройку в дефолт молча, и увидел бы это только пользователь.
     */
    @Test
    fun toml_matches_rust_contract() {
        assertEquals("[transport]\nmode = \"on\"\n", NodeConfig.toml(relayForwarding = true))
    }

    /**
     * Выключенный релей = отсутствие секции, а не `mode = "off"`: Rust-дефолт
     * и так `Off`. Пустой файл обязан означать ровно «все дефолты».
     */
    @Test
    fun relay_off_writes_empty_file() {
        assertEquals("", NodeConfig.toml(relayForwarding = false))
    }

    @Test
    fun is_valid_node_hex() {
        assertTrue(NodeConfig.isValidNodeHex(addrHex()))
        assertTrue(NodeConfig.isValidNodeHex(addrHex("AABBCCDDEEFF00112233445566778899")))
        assertTrue(NodeConfig.isValidNodeHex("  " + addrHex() + "  "))
        assertFalse(NodeConfig.isValidNodeHex(""))
        assertFalse(NodeConfig.isValidNodeHex(addrHex().dropLast(2))) // короткий
        assertFalse(NodeConfig.isValidNodeHex(addrHex() + "aa")) // длинный
        assertFalse(NodeConfig.isValidNodeHex("zz" + addrHex().drop(2))) // не-hex
    }

    @Test
    fun write_then_read_roundtrip_and_clear() {
        val dir = File.createTempFile("min-cfg", "").let {
            it.delete()
            it.mkdirs()
            it
        }
        try {
            val f = File(dir, NodeConfig.FILE_NAME)
            // Legacy file from before META-1 carries the hash; a write drops it.
            f.writeText("[propagation]\nnode_dest_hex = \"${addrHex()}\"\n")
            NodeConfig.write(dir, relayForwarding = true)
            assertFalse(f.readText().contains("node_dest_hex"))
            assertTrue(f.readText().contains("[transport]"))

            // Очистка настроек → файл перезаписан пустым (Rust defaults).
            NodeConfig.write(dir, relayForwarding = false)
            assertEquals("", f.readText())
        } finally {
            dir.deleteRecursively()
        }
    }
}
