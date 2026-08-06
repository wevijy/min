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
        assertEquals("", NodeConfig.toml(null))
        assertEquals("", NodeConfig.toml(""))
        assertEquals("", NodeConfig.toml("   "))
    }

    @Test
    fun hex_yields_propagation_section() {
        val hex = addrHex()
        val out = NodeConfig.toml(hex)
        assertTrue(out.contains("[propagation]"))
        assertTrue(out.contains("node_dest_hex = \"$hex\""))
    }

    @Test
    fun hex_is_trimmed() {
        val out = NodeConfig.toml("  deadbeef  ")
        assertTrue(out.contains("node_dest_hex = \"deadbeef\""))
        assertFalse(out.contains(" deadbeef "))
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
            NodeConfig.write(dir, hex)
            val f = File(dir, NodeConfig.FILE_NAME)
            assertTrue(f.exists())
            assertTrue(f.readText().contains(hex))

            // Очистка настройки → файл перезаписан пустым (Rust defaults).
            NodeConfig.write(dir, null)
            assertEquals("", f.readText())
        } finally {
            dir.deleteRecursively()
        }
    }
}
