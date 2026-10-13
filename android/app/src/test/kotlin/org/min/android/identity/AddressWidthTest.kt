// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.BuildConfig
import org.min.android.addrHex
import org.min.android.addrHexGrouped

/**
 * WIDTH-DRIFT S2 (FFI-CONST-SYNC) — detector of address-width drift across the
 * Rust↔Kotlin boundary.
 *
 * Kotlin cannot check the width itself: `min-identity::ADDRESS_LEN`
 * lives behind the FFI boundary. Production code already derives from it
 * (`BuildConfig.RUST_ADDRESS_LEN` → [AddressWidth]), so by itself it does not break
 * when the width changes; it drifts silently. Silent is bad: the address width is not
 * a setting but an agreement of all network participants, and changing it is a hard
 * cutover (compatibility with QR codes and contact cards already sent, QR capacity,
 * the safety-number format, the stored address book). So this is a tripwire here:
 * **the width against which the Kotlin side has actually been verified**.
 *
 * On drift this test turns red. What to do: go through the consumers and make sure
 * [AddressWidth] (`ContactHash`, `NodeConfig`, `SafetyNumber`,
 * `MinService.parseBleUrlId`, `BleRadioManager`, `BleChallengeStateMachine`),
 * the width is derived everywhere and the cutover is thought through, and only then
 * raise the number below.
 */
class AddressWidthTest {

    /**
     * Address width (bytes) that the Kotlin side has been verified against.
     * Raised BY HAND, and only together with a review of the cutover — see the class KDoc.
     */
    private val reviewedAddressBytes = 24

    @Test
    fun rust_address_len_matches_the_width_kotlin_was_reviewed_for() {
        assertEquals(
            "Address width in Rust (min-identity::ADDRESS_LEN = " +
                "${BuildConfig.RUST_ADDRESS_LEN}) diverged from the value " +
                "the Kotlin side was verified against ($reviewedAddressBytes). This is a hard " +
                "cutover, not a tunable: walk the AddressWidth consumers and " +
                "raise reviewedAddressBytes deliberately.",
            reviewedAddressBytes,
            BuildConfig.RUST_ADDRESS_LEN,
        )
    }

    @Test
    fun address_width_is_derived_from_rust_not_hardcoded() {
        assertEquals(BuildConfig.RUST_ADDRESS_LEN, AddressWidth.BYTES)
        assertEquals(AddressWidth.BYTES * 2, AddressWidth.HEX_CHARS)
    }

    @Test
    fun address_is_wider_than_rns_truncated_hash() {
        // Mirror of the min-identity compile-time invariant (ADDRESS_LEN >
        // TRUNCATED_HASH_LEN): while the widths differ, an address cannot be confused
        // with msg_hash/packet_hash/link_id, which stay 16 bytes.
        assertTrue(
            "address (${AddressWidth.BYTES}B) must be wider than the RNS truncated_hash (16B)",
            AddressWidth.BYTES > 16,
        )
    }

    @Test
    fun generated_test_addresses_have_the_current_width() {
        assertEquals(AddressWidth.HEX_CHARS, addrHex().length)
        assertEquals(AddressWidth.HEX_CHARS, addrHex("AABBCCDDEEFF00112233445566778899").length)
        // The grouped form of IdentityScreen passes normalization without loss.
        assertEquals(addrHex(), ContactHash.normalize(addrHexGrouped()))
    }
}
