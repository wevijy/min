// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

import org.min.android.BuildConfig

/**
 * WIDTH-DRIFT S2 (FFI-CONST-SYNC): the single point on the Kotlin side where the
 * protocol address width lives.
 *
 * An address is `identity_hash` / `destination_hash` / `transport_id` / BLE
 * `peer_id`; all of them have the same width (Rust: `min-identity::ADDRESS_LEN`).
 * The value is NOT a literal: it arrives from the Rust source via
 * `BuildConfig.RUST_ADDRESS_LEN` (parsed in `app/build.gradle.kts` at the
 * configuration stage). The runtime FFI returns the same number — `uniffi.min_ffi
 * .addressLen()`; the check of the production constant against the live `.so` is in
 * `AddressWidthFfiInstrumentedTest` (catches a stale `.so` on sideload).
 *
 * **Why this way.** Widening the address from 16 to 24 bytes (`A1b`, `90c656c`) was
 * propagated across the Rust sites by the compiler, but five Kotlin sites stayed at 16 and
 * silently broke contact-QR scanning, invite-QR scanning, manual address entry,
 * adding a node, parsing `ble://` peer IDs and the verification screen. The compiler does not
 * look across the FFI boundary, so the number must not live there.
 *
 * **Do not confuse** with the RNS `truncated_hash` width (16 bytes): `msg_hash`,
 * `packet_hash` and `link_id` live under it; they are not addresses and do not grow with
 * the address.
 */
object AddressWidth {

    /** Address width in bytes (Rust `min-identity::ADDRESS_LEN`). */
    val BYTES: Int = BuildConfig.RUST_ADDRESS_LEN

    /** The same in hex characters, the form in which addresses travel through UI/QR/URI. */
    val HEX_CHARS: Int = BYTES * 2
}
