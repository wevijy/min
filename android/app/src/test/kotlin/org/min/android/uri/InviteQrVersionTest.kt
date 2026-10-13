// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.Encoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.addrHex

/**
 * `GROUP-FABRICATED-IN-OWNERS-NAME`, arm Q8b.
 *
 * The `GROUP-ROLE-CERTS-V2` design estimated the URI lengths by arithmetic
 * over the code — 177 today, 246 after the edit, 309 for the rejected variant B — but
 * **the QR code version remains `UNCONFIRMED`**: it does not follow from the length; it is
 * set by the encoding mode and the correction level.
 *
 * The mode here is **byte**, and this is not a choice but a consequence: the alphanumeric alphabet
 * of a QR contains none of `?`, `&`, `=`, nor lowercase letters, while the URI has all
 * four. The correction level is **L**: [QRCodeWriter] without hints picks
 * exactly that one, while the app calls it without hints.
 * (`ui/components/Qr.kt`, `QRCodeWriter().encode(content, QR_CODE, …)`).
 *
 * The instrument is read in two formats, so that the match is not a match
 * of one counter with itself:
 * 1. [Encoder.encode] → `version.versionNumber` — a direct number;
 * 2. the matrix width of [QRCodeWriter] (what the app actually draws) —
 *    `17 + 4×version` plus a quiet zone of 4 modules on each side.
 *
 * Pre-registration of both outcomes (§11, Q8b):
 * - **passed** ⇔ 246 and 309 differ by no more than one version AND
 *   246 is not heavier than version 12;
 * - **failed** ⇔ the difference is more than one version OR 246 ≥ version 13; then
 *   the §5.6 choice goes back to the user.
 */
class InviteQrVersionTest {

    private fun body(len: Int): String {
        // Exactly the alphabet that is in the URI: lowercase hex and separators.
        val head = "min://invite?gid="
        require(len > head.length)
        return head + "0123456789abcdef".repeat(len).take(len - head.length)
    }

    /** The QR version by a direct reading of the encoder (level L, byte mode). */
    private fun version(content: String): Int =
        Encoder.encode(content, ErrorCorrectionLevel.L).version.versionNumber

    /** The second format of the same instrument: the matrix width the UI draws. */
    private fun matrixWidth(content: String): Int =
        QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 1, 1).width

    @Test
    fun the_two_readings_of_the_instrument_agree() {
        val quietZone = 4
        for (len in listOf(177, 246, 309)) {
            val s = body(len)
            assertEquals("scene length $len", len, s.length)
            val v = version(s)
            assertEquals(
                "version $v from the encoder does not match the matrix width at $len characters",
                17 + 4 * v + 2 * quietZone,
                matrixWidth(s),
            )
        }
    }

    @Test
    fun the_new_uri_length_stays_within_one_qr_version_of_the_rejected_variant() {
        val v177 = version(body(177))
        val v246 = version(body(246))
        val v309 = version(body(309))
        println("QR-VERSIONS byte/L: 177 -> v$v177, 246 -> v$v246, 309 -> v$v309")

        assertTrue(
            "246 characters is heavier than version 12 (got v$v246) — the §5.6 choice goes to the user",
            v246 <= 12,
        )
        assertTrue(
            "246 (v$v246) and 309 (v$v309) differ by more than one version",
            v309 - v246 <= 1,
        )
        // Monotonicity is a control on the instrument: if a longer string gave a
        // smaller version, we would be measuring the wrong thing.
        assertTrue("v177=$v177 v246=$v246", v177 <= v246)
        assertTrue("v246=$v246 v309=$v309", v246 <= v309)
    }

    /**
     * A real URI, built by the same builder as in production, lands in the same
     * version as a synthetic string of its length. Otherwise the measurement above would be about a
     * string nobody shows.
     */
    @Test
    fun the_real_built_uri_lands_in_the_same_version_as_its_synthetic_twin() {
        val real = InviteUri.build(
            groupIdHex = "a2d4c853122c0d90ec4c6212a1b660d3",
            inviterHashHex = addrHex("cd20711c21e5be5fd6535779f1c3664a"),
            inviterKeyHex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            tokenHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        assertEquals(246, real.length)
        assertEquals(version(body(246)), version(real))
    }
}
