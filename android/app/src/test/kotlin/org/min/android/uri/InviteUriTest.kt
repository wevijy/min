// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.addrHex

private const val GID = "a2d4c853122c0d90ec4c6212a1b660d3"
// WIDTH-DRIFT S2: the inviter is an ADDRESS; its width comes from AddressWidth (not a literal).
// GID above is an MLS group_id of arbitrary length; it is not tied to the address width.
private val INVITER = addrHex("cd20711c21e5be5fd6535779f1c3664a")
private const val KEY = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
private const val TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

private fun url(
    gid: String = GID,
    inviter: String = INVITER,
    key: String? = KEY,
    token: String? = TOKEN,
): String = buildString {
    append("min://invite?gid=").append(gid)
    append("&inviter=").append(inviter)
    if (key != null) append("&key=").append(key)
    if (token != null) append("&token=").append(token)
}

class InviteUriTest {

    @Test
    fun parses_canonical_url() {
        val u = InviteUri.parse(url())
        assertEquals(InviteUri(GID, INVITER, KEY, TOKEN), u)
    }

    @Test
    fun lowercases_hex_inputs() {
        val u = InviteUri.parse(
            url(gid = GID.uppercase(), inviter = INVITER.uppercase(), key = KEY.uppercase(), token = TOKEN.uppercase()),
        )
        assertEquals(GID, u?.groupIdHex)
        assertEquals(INVITER, u?.inviterHashHex)
        assertEquals(KEY, u?.inviterKeyHex)
        assertEquals(TOKEN, u?.tokenHex)
    }

    @Test
    fun rejects_wrong_scheme() {
        assertNull(InviteUri.parse(url().replaceFirst("min://", "http://")))
    }

    @Test
    fun rejects_wrong_authority() {
        assertNull(InviteUri.parse(url().replaceFirst("//invite", "//contact")))
    }

    @Test
    fun rejects_missing_token() {
        assertNull(InviteUri.parse(url(token = null)))
    }

    @Test
    fun rejects_short_token() {
        assertNull(InviteUri.parse(url(token = "deadbeef")))
    }

    @Test
    fun rejects_non_hex_token() {
        assertNull(InviteUri.parse(url(token = "g".repeat(64))))
    }

    @Test
    fun rejects_empty_gid() {
        assertNull(InviteUri.parse(url(gid = "")))
    }

    @Test
    fun rejects_non_hex_gid() {
        assertNull(InviteUri.parse(url(gid = "zzz")))
    }

    @Test
    fun rejects_inviter_of_wrong_width() {
        // WIDTH-DRIFT S1: exactly this path was broken: an inviter of the real
        // width was rejected, because ContactHash expected the old one.
        assertNull(InviteUri.parse(url(inviter = INVITER.dropLast(2))))
        assertNull(InviteUri.parse(url(inviter = INVITER + "aa")))
    }

    // ===== GROUP-FABRICATED-IN-OWNERS-NAME: hand Q6 =====

    /**
     * An old QR without `key`. Parsing stopped working for it: joining by it would mean
     * joining without verifying the signing key, which is exactly what this fixes.
     */
    @Test
    fun rejects_missing_key() {
        assertNull(InviteUri.parse(url(key = null)))
    }

    @Test
    fun rejects_short_key() {
        assertNull(InviteUri.parse(url(key = KEY.dropLast(2))))
    }

    @Test
    fun rejects_long_key() {
        assertNull(InviteUri.parse(url(key = KEY + "aa")))
    }

    @Test
    fun rejects_non_hex_key() {
        assertNull(InviteUri.parse(url(key = "g".repeat(64))))
    }

    /**
     * A refusal by [InviteUri.parse] on an old QR must be distinguishable from "this is not
     * our QR at all": otherwise the person would read a message about a contact address.
     */
    @Test
    fun a_keyless_invite_is_still_recognised_as_an_invite() {
        val stale = url(key = null)
        assertNull(InviteUri.parse(stale))
        assertTrue(InviteUri.looksLikeInvite(stale))
        assertFalse(InviteUri.looksLikeInvite("min://contact?hash=$INVITER"))
        assertFalse(InviteUri.looksLikeInvite("just some text"))
        // Positive control: an invitation that was parsed is also an invitation.
        assertTrue(InviteUri.looksLikeInvite(url()))
    }

    @Test
    fun builds_roundtrip_url() {
        val built = InviteUri.build(GID, INVITER, KEY, TOKEN)
        assertEquals(InviteUri(GID, INVITER, KEY, TOKEN), InviteUri.parse(built))
    }

    /**
     * `GROUP-FABRICATED-IN-OWNERS-NAME`: the URI length is an input of hand Q8b
     * ([InviteQrVersionTest]), and computing it there from the same literals would mean
     * checking the instrument by itself. Here it is measured from the BUILDER.
     *
     * 177 → 246 characters: `&key=` (5) plus 64 hex.
     */
    @Test
    fun the_built_url_is_246_characters() {
        assertEquals(246, InviteUri.build(GID, INVITER, KEY, TOKEN).length)
        // Control: without `key` the same builder produced 177.
        assertEquals(177, InviteUri.build(GID, INVITER, KEY, TOKEN).length - "&key=$KEY".length)
    }
}
