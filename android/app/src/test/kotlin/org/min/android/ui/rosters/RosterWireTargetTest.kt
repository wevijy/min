// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.addrHex
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.RosterMemberInfo

/**
 * ROSTER-DESTHASH: the address of the roster's wire signal must be the one
 * computed by Rust, and it must NOT be derived from any key material.
 *
 * The test is a counterfactual to the dead mirror `pubkeyHexToDestHashHex`: it derived
 * the address from `memberIdentityHex`, requiring exactly 128 characters, and on a live
 * hybrid hex it silently returned `null`. So every check runs on TWO key forms of
 * different length: any attempt to compute the address again in Kotlin gives
 * different answers on them and fails here.
 */
class RosterWireTargetTest {

    private companion object {
        /**
         * The form in which FFI actually returns the identity (hybrid: core ‖ ML-DSA
         * pub). The exact length does not matter to the test and is deliberately not
         * checked against anything — what matters is only that it is NOT 128 characters,
         * the length the retired mirror was written for.
         */
        const val HYBRID_HEX_LIKE = "ab"
        const val HYBRID_HEX_REPEATS = 1008

        /** The old (core-64) form — exactly what the mirror was able to digest. */
        const val CORE_HEX_REPEATS = 64
    }

    private fun member(identityHex: String, destHashHex: String) = RosterMemberInfo(
        memberIdentityHex = identityHex,
        memberDestHashHex = destHashHex,
        role = FfiRosterRole.MEMBER,
        addedAtMs = 0,
    )

    private fun roster(identityHex: String, destHashHex: String) = RosterInfo(
        rosterIdHex = "00112233445566778899aabbccddeeff",
        ownerIdentityHex = identityHex,
        ownerDestHashHex = destHashHex,
        name = "ch",
        policy = FfiRosterPolicy.GROUP,
        myRole = FfiRosterRole.MEMBER,
        createdAtMs = 0,
        joinedAtMs = 0,
    )

    @Test
    fun member_wire_target_is_the_address_rust_computed() {
        val dest = addrHex("a1b2c3d4")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        assertEquals(dest, memberWireTarget(member(hybrid, dest)))
    }

    @Test
    fun member_wire_target_does_not_depend_on_identity_material() {
        // The same address with two different key blobs: the address is not
        // derived from the key on the Kotlin side — it arrives ready.
        val dest = addrHex("a1b2c3d4")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        val core = HYBRID_HEX_LIKE.repeat(CORE_HEX_REPEATS)
        assertEquals(memberWireTarget(member(core, dest)), memberWireTarget(member(hybrid, dest)))
        assertEquals(dest, memberWireTarget(member(core, dest)))
    }

    @Test
    fun owner_wire_target_is_the_address_rust_computed() {
        val dest = addrHex("beef")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        assertEquals(dest, ownerWireTarget(roster(hybrid, dest)))
    }

    @Test
    fun owner_wire_target_does_not_depend_on_identity_material() {
        val dest = addrHex("beef")
        val hybrid = HYBRID_HEX_LIKE.repeat(HYBRID_HEX_REPEATS)
        val core = HYBRID_HEX_LIKE.repeat(CORE_HEX_REPEATS)
        assertEquals(ownerWireTarget(roster(core, dest)), ownerWireTarget(roster(hybrid, dest)))
        assertEquals(dest, ownerWireTarget(roster(core, dest)))
    }
}
