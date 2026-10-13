// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.BuildConfig

/**
 * `KOTLIN-RUST-CONST-DUPLICATES-UNGUARDED` — a detector of a mismatch of the role byte
 * across the Rust↔Kotlin boundary.
 *
 * `GroupRole.toU8()` ([GroupStore]) is a second copy of `Role::to_u8`
 * (`crates/min-node/src/roles.rs`), and it travels over FFI into `changeGroupRole` and
 * `GroupRolesSnapshot`. The compiler does not look across the FFI boundary, and a mismatch
 * would show up **not as a refusal**: `GroupRole.fromU8` fail-safes an unknown
 * byte into `Member`, i.e. the group owner would silently become a participant.
 *
 * The correspondence comes from the Rust source itself
 * (`BuildConfig.RUST_ROLE_WIRE_BYTES`, parsed in `app/build.gradle.kts`),
 * so there is no third copy of the numbers here — there is a cross-check of the two existing ones.
 */
class GroupRoleWireTest {

    private fun rustMapping(): Map<String, Int> =
        BuildConfig.RUST_ROLE_WIRE_BYTES
            .split(",")
            .filter { it.isNotBlank() }
            .associate { entry ->
                val (name, byte) = entry.split("=")
                name to byte.toInt()
            }

    @Test
    fun every_rust_variant_maps_to_the_same_byte_in_kotlin() {
        val rust = rustMapping()
        // Power against an independent count: the parsed pairs must be
        // as many as the commas+1 in the source string (the template could have
        // missed the shape of a branch — that is "the parser does not know the shape", not "fewer
        // roles").
        assertEquals(
            "fewer pairs parsed than in BuildConfig: ${BuildConfig.RUST_ROLE_WIRE_BYTES}",
            BuildConfig.RUST_ROLE_WIRE_BYTES.count { it == ',' } + 1,
            rust.size,
        )
        assertTrue("the Rust side is not visible at all", rust.isNotEmpty())

        var checked = 0
        for ((name, byte) in rust) {
            val role = GroupRole.valueOf(name)
            assertEquals(
                "wire byte of role $name diverged from Rust",
                byte.toUByte(),
                role.toU8(),
            )
            assertEquals("fromU8($byte) must return $name", role, GroupRole.fromU8(byte.toUByte()))
            checked++
        }
        assertEquals("roles checked", rust.size, checked)
    }

    @Test
    fun the_two_sides_know_the_same_set_of_roles() {
        // A one-sided cross-check is not enough: a new role in Rust without a pair in Kotlin
        // would arrive as `Member`, a new one in Kotlin would go out as a byte
        // that Rust does not know.
        assertEquals(
            GroupRole.values().map { it.name }.toSortedSet(),
            rustMapping().keys.toSortedSet(),
        )
    }

    @Test
    fun wire_bytes_are_distinct() {
        val bytes = rustMapping().values
        assertEquals("two names on one byte = indistinguishable roles", bytes.size, bytes.toSet().size)
    }
}
