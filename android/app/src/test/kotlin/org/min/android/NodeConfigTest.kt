package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Шаг 4.5 Phase 5: `config.toml` writer для Rust-FFI propagation-настройки.
 * Чистая логика — без Android-зависимостей (plain JVM).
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
        val out = NodeConfig.toml("0123456789abcdef0123456789abcdef")
        assertTrue(out.contains("[propagation]"))
        assertTrue(
            out.contains("node_dest_hex = \"0123456789abcdef0123456789abcdef\"")
        )
    }

    @Test
    fun hex_is_trimmed() {
        val out = NodeConfig.toml("  deadbeef  ")
        assertTrue(out.contains("node_dest_hex = \"deadbeef\""))
        assertFalse(out.contains(" deadbeef "))
    }

    @Test
    fun is_valid_node_hex() {
        assertTrue(NodeConfig.isValidNodeHex("0123456789abcdef0123456789abcdef"))
        assertTrue(NodeConfig.isValidNodeHex("AABBCCDDEEFF00112233445566778899"))
        assertTrue(NodeConfig.isValidNodeHex("  0123456789abcdef0123456789abcdef  "))
        assertFalse(NodeConfig.isValidNodeHex(""))
        assertFalse(NodeConfig.isValidNodeHex("0123")) // короткий
        assertFalse(
            NodeConfig.isValidNodeHex("0123456789abcdef0123456789abcdefAA") // длинный
        )
        assertFalse(
            NodeConfig.isValidNodeHex("zz23456789abcdef0123456789abcdef") // не-hex
        )
    }

    @Test
    fun write_then_read_roundtrip_and_clear() {
        val dir = File.createTempFile("min-cfg", "").let {
            it.delete()
            it.mkdirs()
            it
        }
        try {
            NodeConfig.write(dir, "aabbccddeeff00112233445566778899")
            val f = File(dir, NodeConfig.FILE_NAME)
            assertTrue(f.exists())
            assertTrue(f.readText().contains("aabbccddeeff00112233445566778899"))

            // Очистка настройки → файл перезаписан пустым (Rust defaults).
            NodeConfig.write(dir, null)
            assertEquals("", f.readText())
        } finally {
            dir.deleteRecursively()
        }
    }
}
