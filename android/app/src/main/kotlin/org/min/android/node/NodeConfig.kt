// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import java.io.File
import org.min.android.identity.AddressWidth

/**
 * The record of `config.toml`, which the Rust FFI (`min-node::Config::
 * load_or_default`) reads on every `start_*`. Path = `<filesDir>/config.toml`
 * (the same as `NodeApi(filesDir.absolutePath)`).
 *
 * Unit 10: the toggle "relay other people's messages" → `[transport] mode`.
 * META-1: the hash of the propagation node (Step 4.5 Phase 5) is NO LONGER written here —
 * the file lies on disk in the open, and the hash reveals whose delivery node the
 * user has; it is sealed in prefs and goes to the core through FFI
 * (`NodeApi.setPropagationNodeHex`). The other sections are optional
 * (`#[serde(default)]` on the Rust side), so a minimal TOML is valid.
 * A full rebuild of the file from the current settings covers both installing and
 * clearing (nothing set → an empty file → Rust defaults).
 *
 * [toml] is pure (unit-testable without Android); [write] is the I/O wrapper.
 */
object NodeConfig {

    const val FILE_NAME = "config.toml"

    /**
     * Build the contents of `config.toml` from the current settings.
     *
     * The file is overwritten WHOLE, so all the settings that live in it
     * must come here in one call: a parameter is added to the signature rather than read from
     * prefs inside — otherwise another call with one setting would silently erase a neighbour
     * (the compiler enumerates the call sites, instead of the user catching it).
     *
     * A disabled relay is the ABSENCE of a `[transport]` section, not `mode =
     * "off"`: the Rust default is `Off` anyway, and an empty file must mean exactly
     * "all defaults". The exact text is frozen on both sides, see
     * [NodeConfigTest.toml_matches_rust_contract] and the Rust test
     * `config::tests::android_writer_toml_parses`.
     */
    fun toml(relayForwarding: Boolean): String =
        if (relayForwarding) "[transport]\nmode = \"on\"\n" else ""

    /** Overwrite `<filesDir>/config.toml` from the settings (idempotent). */
    fun write(filesDir: File, relayForwarding: Boolean) {
        File(filesDir, FILE_NAME).writeText(toml(relayForwarding))
    }

    /**
     * Is a node's hex destination hash valid: exactly [AddressWidth.HEX_CHARS]
     * hex characters. For UX validation of the field (Rust `node_dest()` is defensive, but
     * a silent None on a typo = bad UX). The validator does NOT accept an empty string —
     * "clearing" is checked separately by the caller
     * (`blank || isValidNodeHex`).
     *
     * WIDTH-DRIFT S1: this used to say `== 32` (16 bytes) — after the widening of the
     * address to 24 bytes, a node could not be added by hand at all.
     */
    fun isValidNodeHex(s: String): Boolean {
        val t = s.trim()
        return t.length == AddressWidth.HEX_CHARS &&
            t.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }
}
