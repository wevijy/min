// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val GID = "a2d4c853122c0d90ec4c6212a1b660d3"
// WIDTH-DRIFT S2: inviter — АДРЕС, ширина из AddressWidth (не литерал).
// GID выше — MLS group_id произвольной длины, к ширине адреса не привязан.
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
        // WIDTH-DRIFT S1: ровно этот путь был сломан — inviter настоящей
        // ширины отвергался, потому что ContactHash ждал старую.
        assertNull(InviteUri.parse(url(inviter = INVITER.dropLast(2))))
        assertNull(InviteUri.parse(url(inviter = INVITER + "aa")))
    }

    // ===== GROUP-FABRICATED-IN-OWNERS-NAME: рука Q6 =====

    /**
     * Старый QR — без `key`. Разбираться перестал: вступать по нему значило бы
     * вступать без сверки ключа подписи, то есть ровно то, что лечится.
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
     * Отказ [InviteUri.parse] на старом QR обязан быть отличим от «это вообще
     * не наш QR»: иначе человек прочтёт сообщение про адрес контакта.
     */
    @Test
    fun a_keyless_invite_is_still_recognised_as_an_invite() {
        val stale = url(key = null)
        assertNull(InviteUri.parse(stale))
        assertTrue(InviteUri.looksLikeInvite(stale))
        assertFalse(InviteUri.looksLikeInvite("min://contact?hash=$INVITER"))
        assertFalse(InviteUri.looksLikeInvite("just some text"))
        // Положительный контроль: разобравшееся приглашение — тоже приглашение.
        assertTrue(InviteUri.looksLikeInvite(url()))
    }

    @Test
    fun builds_roundtrip_url() {
        val built = InviteUri.build(GID, INVITER, KEY, TOKEN)
        assertEquals(InviteUri(GID, INVITER, KEY, TOKEN), InviteUri.parse(built))
    }

    /**
     * `GROUP-FABRICATED-IN-OWNERS-NAME`: длина URI — это вход руки Q8b
     * ([InviteQrVersionTest]), и считать её там по тем же литералам значило бы
     * проверить прибор им самим. Здесь она снимается со СБОРЩИКА.
     *
     * 177 → 246 символов: `&key=` (5) плюс 64 hex.
     */
    @Test
    fun the_built_url_is_246_characters() {
        assertEquals(246, InviteUri.build(GID, INVITER, KEY, TOKEN).length)
        // Контроль: без `key` тот же сборщик давал 177.
        assertEquals(177, InviteUri.build(GID, INVITER, KEY, TOKEN).length - "&key=$KEY".length)
    }
}
