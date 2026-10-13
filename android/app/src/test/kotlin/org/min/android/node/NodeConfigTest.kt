// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import org.min.android.addrHex

/**
 * Step 4.5 Phase 5 → META-1: `config.toml` writer for the Rust FFI (relay only).
 * Pure logic, no Android dependencies (plain JVM).
 *
 * WIDTH-DRIFT S2: node addresses are built from [AddressWidth] via [addrHex] —
 * a literal of the old width kept `isValidNodeHex` green, while a node could not be
 * added by hand at all.
 */
class NodeConfigTest {

    /**
     * META-1: the delivery node hash is not written to the open file — it goes to the core
     * via FFI. The former signature `toml(hex, relay)` wrote it into
     * `[propagation] node_dest_hex`; the section no longer exists for any input.
     */
    @Test
    fun propagation_hash_is_never_written() {
        assertFalse(NodeConfig.toml(relayForwarding = true).contains("propagation"))
        assertFalse(NodeConfig.toml(relayForwarding = false).contains("propagation"))
    }

    /**
     * Unit 10, cross-language contract. The EXACT text is frozen: it is parsed by
     * Rust (`min-node::config::tests::android_writer_toml_parses` holds the same
     * literals). A `contains` check is not suitable here — a format divergence
     * (an extra space, a different value case, a lost newline)
     * silently moves the setting to the default, and only the user would notice.
     */
    @Test
    fun toml_matches_rust_contract() {
        assertEquals("[transport]\nmode = \"on\"\n", NodeConfig.toml(relayForwarding = true))
    }

    /**
     * A disabled relay means no section, not `mode = "off"`: the Rust default
     * is already `Off`. An empty file must mean exactly "all defaults".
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
        assertFalse(NodeConfig.isValidNodeHex(addrHex().dropLast(2))) // too short
        assertFalse(NodeConfig.isValidNodeHex(addrHex() + "aa")) // too long
        assertFalse(NodeConfig.isValidNodeHex("zz" + addrHex().drop(2))) // not hex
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

            // Clearing the settings → the file is overwritten empty (Rust defaults).
            NodeConfig.write(dir, relayForwarding = false)
            assertEquals("", f.readText())
        } finally {
            dir.deleteRecursively()
        }
    }
}
