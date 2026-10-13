// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/**
 * `FFI-CONFIG-ERRORS-SWALLOWED`, the Kotlin half of variant 3.
 *
 * The instrument is the same function the screen calls. The question is not "does it compile",
 * but "does it distinguish the branches that Rust distinguishes": if all three `kind`s
 * collapse into one wording, the banner will appear but the hint will be about the wrong
 * thing, and the user will go fix the wrong file.
 *
 * ⚠️ The list of inputs is kept in pair with the live discriminator
 * `NodeApi::config_error_kind` (`crates/min-ffi/src/lib.rs`, the
 * `ConfigError` match is exhaustive). The strings are taken exactly as Rust prints them.
 */
class ConfigFallbackPolicyTest {

    /** All three branches that Rust can return today. */
    private val fromRust = listOf("read", "malformed", "unsupported")

    @Test
    fun every_kind_rust_can_send_gets_its_own_reason() {
        val mapped = fromRust.map { configFallbackReason(it) }
        // Execution proof: the whole list was walked, not just the first element.
        assertEquals("branches examined", 3, mapped.size)
        assertEquals(
            "two branches collapsed into one wording",
            3,
            mapped.toSet().size,
        )
        assertEquals(ConfigFallbackReason.READ, configFallbackReason("read"))
        assertEquals(ConfigFallbackReason.MALFORMED, configFallbackReason("malformed"))
        assertEquals(ConfigFallbackReason.UNSUPPORTED, configFallbackReason("unsupported"))
    }

    /**
     * CONTROL: an unknown branch must not be allowed to become "nothing to show".
     * A new `ConfigError` variant in Rust will appear before the string here, and
     * a silent blank would bring back exactly the defect this is all for.
     */
    @Test
    fun an_unknown_kind_still_shows_something() {
        assertEquals(ConfigFallbackReason.UNKNOWN, configFallbackReason("brand-new-branch"))
        assertEquals(ConfigFallbackReason.UNKNOWN, configFallbackReason(""))
    }

    /** A value from the other side of the seam arrives as is — we normalize the form ourselves. */
    @Test
    fun formatting_from_the_other_side_does_not_lose_the_branch() {
        assertEquals(ConfigFallbackReason.UNSUPPORTED, configFallbackReason(" Unsupported "))
        assertNotEquals(ConfigFallbackReason.UNKNOWN, configFallbackReason("MALFORMED"))
    }
}
