// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

import java.math.BigInteger
import java.security.MessageDigest

/**
 * MSGR-VERIFY: a safety number (Signal-like) for out-of-band
 * comparison of identities — anti-MITM when adding a contact.
 *
 * **Why from the dest-hash, and NOT from the full pubkeys (and why this is
 * cryptographically neat):** in RNS `dest_hash =
 * SHA-256(name_hash ‖ SHA-256(pubkey)[:16])[:16]`, and `AnnouncePacket::
 * verify()` (`min-packet/announce.rs:248-256`) rejects any announce
 * where this equality does not hold, plus the Ed25519 signature. So a substitution of the
 * identity key under a fixed dest-hash = a search for a 128-bit
 * SHA-256 second preimage (infeasible). Comparing two dest-hashes is
 * cryptographically equivalent to comparing pubkeys in this architecture —
 * no new FFI for the peer pubkey is needed.
 *
 * The residual gap that the number comparison closes is NOT cryptography
 * (that is sound) but: (1) the trustworthiness of the channel through which the dest-hash
 * reached the user (QR in person = trusted; copy-paste / by ear = untrusted);
 * (2) human comparability — comparing dozens of hex characters by ear or
 * by eye is unreliable, hence chunked decimal as in Signal.
 *
 * **Scope v1 = the LXMF delivery destination.** If one identity
 * gets a second destination type (propagation / file / group), the number becomes
 * per-(identity, app-name); for now we do NOT abstract it (YAGNI).
 *
 * Derivation (deterministic from both sides — the input is symmetric):
 *  1. `(lo, hi) = lexicographic_sort(my_dest_hash, peer_dest_hash)` —
 *     byte comparison as unsigned; symmetry = both sides get one
 *     number regardless of who is "mine".
 *  2. `digest = SHA-256(DOMAIN ‖ lo ‖ hi)` — DOMAIN separation protects
 *     against an accidental collision with any future protocol hash over the same
 *     bytes.
 *  3. The first 16 bytes of `digest` → big-endian unsigned `BigInteger` →
 *     a decimal string, left zero-padded to 40 digits (~128 bits ≤ 10^40).
 *  4. 8 groups of 5 digits separated by a space (the Signal-like format).
 */
object SafetyNumber {

    /**
     * A versioned domain separator, given as `byteArrayOf`
     * (integer literals — the source has no space / NUL characters, so it is not
     * distorted by tools). The value is ASCII `min-safety-v1`
     * + a `0x20` terminator. Changing it = a format change → bump `v1`.
     */
    private val DOMAIN = byteArrayOf(0x6d, 0x69, 0x6e, 0x2d, 0x73, 0x61, 0x66, 0x65, 0x74, 0x79, 0x2d, 0x76, 0x31, 0x20)

    /**
     * The dest-hash width on input is derived from [AddressWidth], NOT a literal.
     * WIDTH-DRIFT S1: this used to say 16, and the `require` below threw on
     * every real address — the verification screen did not work at all.
     */
    private val DEST_HASH_LEN = AddressWidth.BYTES

    /**
     * The truncation width of the digest is 16 bytes ≈ 128 bits of number entropy.
     * This is NOT an address: it is a format parameter of the number itself (40 decimal digits),
     * it does not grow with the address. Changing it = a format change → bump `v1` DOMAIN.
     */
    private const val TRUNCATE_LEN = 16
    private const val DECIMAL_DIGITS = 40
    private const val GROUP = 5

    /**
     * The safety number for a pair of dest-hashes (hex, [AddressWidth.HEX_CHARS]
     * characters each). Symmetric: `compute(a, b) == compute(b, a)`.
     *
     * @throws IllegalArgumentException if the hex is invalid / not [DEST_HASH_LEN]
     *   bytes.
     */
    fun compute(myDestHashHex: String, peerDestHashHex: String): String {
        val a = hexToBytes(myDestHashHex)
        val b = hexToBytes(peerDestHashHex)
        require(a.size == DEST_HASH_LEN && b.size == DEST_HASH_LEN) {
            "dest-hash must be $DEST_HASH_LEN bytes"
        }
        val (lo, hi) = if (unsignedCompare(a, b) <= 0) a to b else b to a

        val md = MessageDigest.getInstance("SHA-256")
        md.update(DOMAIN)
        md.update(lo)
        md.update(hi)
        val digest = md.digest()

        val truncated = digest.copyOfRange(0, TRUNCATE_LEN)
        // signum=1 → unsigned big-endian interpretation (without the sign bit).
        val decimal = BigInteger(1, truncated).toString()
            .padStart(DECIMAL_DIGITS, '0')

        return decimal.chunked(GROUP).joinToString(" ")
    }

    /** Lexicographic comparison of bytes as unsigned. */
    private fun unsignedCompare(x: ByteArray, y: ByteArray): Int {
        for (i in x.indices) {
            val xi = x[i].toInt() and 0xFF
            val yi = y[i].toInt() and 0xFF
            if (xi != yi) return xi - yi
        }
        return 0
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "hex has odd length" }
        return ByteArray(hex.length / 2) { i ->
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "invalid hex character" }
            ((hi shl 4) or lo).toByte()
        }
    }
}
