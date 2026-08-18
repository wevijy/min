package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Шаг 4.5 Phase 5: `config.toml` writer для Rust-FFI propagation-настройки.
 * Чистая логика — без Android-зависимостей (plain JVM).
 *
 * WIDTH-DRIFT S2: адреса ноды строятся из [AddressWidth] через [addrHex] —
 * литерал старой ширины держал `isValidNodeHex` зелёным, пока узел вообще
 * нельзя было добавить вручную.
 */
class NodeConfigTest {

    @Test
    fun blank_or_null_hex_yields_empty_toml() {
        assertEquals("", NodeConfig.toml(null, relayForwarding = false))
        assertEquals("", NodeConfig.toml("", relayForwarding = false))
        assertEquals("", NodeConfig.toml("   ", relayForwarding = false))
    }

    @Test
    fun hex_yields_propagation_section() {
        val hex = addrHex()
        val out = NodeConfig.toml(hex, relayForwarding = false)
        assertTrue(out.contains("[propagation]"))
        assertTrue(out.contains("node_dest_hex = \"$hex\""))
    }

    @Test
    fun hex_is_trimmed() {
        val out = NodeConfig.toml("  deadbeef  ", relayForwarding = false)
        assertTrue(out.contains("node_dest_hex = \"deadbeef\""))
        assertFalse(out.contains(" deadbeef "))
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
        assertEquals(
            "[transport]\nmode = \"on\"\n",
            NodeConfig.toml(null, relayForwarding = true),
        )
        assertEquals(
            "[propagation]\nnode_dest_hex = \"aabb\"\n\n[transport]\nmode = \"on\"\n",
            NodeConfig.toml("aabb", relayForwarding = true),
        )
    }

    /**
     * Выключенный релей = отсутствие секции, а не `mode = "off"`: Rust-дефолт
     * и так `Off`. Пустой файл обязан означать ровно «все дефолты».
     */
    @Test
    fun relay_off_writes_no_transport_section() {
        assertEquals("", NodeConfig.toml(null, relayForwarding = false))
        assertFalse(NodeConfig.toml(addrHex(), relayForwarding = false).contains("[transport]"))
    }

    /**
     * Файл переписывается целиком, поэтому две настройки обязаны уживаться:
     * запись одной не смеет стирать другую. Это и есть причина, по которой
     * обе приходят одним вызовом.
     */
    @Test
    fun two_settings_coexist_in_one_file() {
        val hex = addrHex()
        val out = NodeConfig.toml(hex, relayForwarding = true)
        assertTrue(out.contains("node_dest_hex = \"$hex\""))
        assertTrue(out.contains("mode = \"on\""))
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
            val hex = addrHex("aabbccddeeff00112233445566778899")
            NodeConfig.write(dir, hex, relayForwarding = true)
            val f = File(dir, NodeConfig.FILE_NAME)
            assertTrue(f.exists())
            assertTrue(f.readText().contains(hex))
            assertTrue(f.readText().contains("[transport]"))

            // Очистка настроек → файл перезаписан пустым (Rust defaults).
            NodeConfig.write(dir, null, relayForwarding = false)
            assertEquals("", f.readText())
        } finally {
            dir.deleteRecursively()
        }
    }
}
