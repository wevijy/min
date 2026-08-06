package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

private const val GID = "a2d4c853122c0d90ec4c6212a1b660d3"
// WIDTH-DRIFT S2: inviter — АДРЕС, ширина из AddressWidth (не литерал).
// GID выше — MLS group_id произвольной длины, к ширине адреса не привязан.
private val INVITER = addrHex("cd20711c21e5be5fd6535779f1c3664a")
private const val TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

class InviteUriTest {

    @Test
    fun parses_canonical_url() {
        val raw = "min://invite?gid=$GID&inviter=$INVITER&token=$TOKEN"
        val u = InviteUri.parse(raw)
        assertEquals(InviteUri(GID, INVITER, TOKEN), u)
    }

    @Test
    fun lowercases_hex_inputs() {
        val raw = "min://invite?gid=${GID.uppercase()}&inviter=${INVITER.uppercase()}" +
            "&token=${TOKEN.uppercase()}"
        val u = InviteUri.parse(raw)
        assertEquals(GID, u?.groupIdHex)
        assertEquals(INVITER, u?.inviterHashHex)
        assertEquals(TOKEN, u?.tokenHex)
    }

    @Test
    fun rejects_wrong_scheme() {
        val raw = "http://invite?gid=$GID&inviter=$INVITER&token=$TOKEN"
        assertNull(InviteUri.parse(raw))
    }

    @Test
    fun rejects_wrong_authority() {
        val raw = "min://contact?gid=$GID&inviter=$INVITER&token=$TOKEN"
        assertNull(InviteUri.parse(raw))
    }

    @Test
    fun rejects_missing_token() {
        val raw = "min://invite?gid=$GID&inviter=$INVITER"
        assertNull(InviteUri.parse(raw))
    }

    @Test
    fun rejects_short_token() {
        val raw = "min://invite?gid=$GID&inviter=$INVITER&token=deadbeef"
        assertNull(InviteUri.parse(raw))
    }

    @Test
    fun rejects_non_hex_token() {
        val bad = "g".repeat(64)
        val raw = "min://invite?gid=$GID&inviter=$INVITER&token=$bad"
        assertNull(InviteUri.parse(raw))
    }

    @Test
    fun rejects_empty_gid() {
        val raw = "min://invite?gid=&inviter=$INVITER&token=$TOKEN"
        assertNull(InviteUri.parse(raw))
    }

    @Test
    fun rejects_non_hex_gid() {
        val raw = "min://invite?gid=zzz&inviter=$INVITER&token=$TOKEN"
        assertNull(InviteUri.parse(raw))
    }

    @Test
    fun rejects_inviter_of_wrong_width() {
        // WIDTH-DRIFT S1: ровно этот путь был сломан — inviter настоящей
        // ширины отвергался, потому что ContactHash ждал старую.
        val short = "min://invite?gid=$GID&inviter=${INVITER.dropLast(2)}&token=$TOKEN"
        assertNull(InviteUri.parse(short))
        val long = "min://invite?gid=$GID&inviter=${INVITER}aa&token=$TOKEN"
        assertNull(InviteUri.parse(long))
    }

    @Test
    fun builds_roundtrip_url() {
        val url = InviteUri.build(GID, INVITER, TOKEN)
        assertEquals(InviteUri(GID, INVITER, TOKEN), InviteUri.parse(url))
    }
}
