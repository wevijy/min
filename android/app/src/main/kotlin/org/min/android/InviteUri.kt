package org.min.android

import java.net.URI
import java.net.URLDecoder

/**
 * GROUP-FS F10 S4b: парсер QR-invite URL. Зеркало [ContactUri], тот же
 * plain-JVM подход (URLDecoder + java.net.URI), чтобы юнит-тесты не
 * упирались в android.net.Uri stub. Формат:
 *
 *     min://invite?gid=<group_id_hex>&inviter=<dest_hex>&token=<token_hex>
 *
 * - `gid` — hex MLS group_id (произвольная длина; backend cap'ит до
 *   MAX_GROUP_ID_BYTES=64 на wire).
 * - `inviter` — LXMF dest-hash инвайтера (ширина = [AddressWidth], проверяется
 *   через `ContactHash.normalize`; принимается также grouped-формат, если
 *   когда-нибудь решим хранить QR с пробелами).
 * - `token` — 32-байт hex (64 chars) одноразовый invite-token.
 *
 * Невалид (любая часть) ⇒ `null` (forward-compat: не падаем).
 */
data class InviteUri(
    val groupIdHex: String,
    val inviterHashHex: String,
    val tokenHex: String,
) {
    companion object {
        private const val SCHEME = "min"
        private const val AUTHORITY = "invite"
        private const val TOKEN_HEX_LEN = 64

        fun parse(raw: String): InviteUri? {
            val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return null
            if (uri.scheme != SCHEME) return null
            if (uri.authority != AUTHORITY) return null
            val query = uri.rawQuery ?: return null

            val params = HashMap<String, String>()
            for (token in query.split("&")) {
                if (token.isEmpty()) continue
                val key = token.substringBefore("=")
                if (key.isEmpty() || key in params) continue
                params[key] = token.substringAfter("=", "")
            }

            return runCatching {
                val gid = params["gid"]?.let { URLDecoder.decode(it, "UTF-8") } ?: return null
                if (gid.isEmpty() || !gid.all { it.isHex() }) return null
                val inviterRaw = params["inviter"]?.let { URLDecoder.decode(it, "UTF-8") }
                    ?: return null
                val inviter = ContactHash.normalize(inviterRaw) ?: return null
                val tok = params["token"]?.let { URLDecoder.decode(it, "UTF-8") } ?: return null
                if (tok.length != TOKEN_HEX_LEN || !tok.all { it.isHex() }) return null
                InviteUri(
                    groupIdHex = gid.lowercase(),
                    inviterHashHex = inviter.lowercase(),
                    tokenHex = tok.lowercase(),
                )
            }.getOrNull()
        }

        private fun Char.isHex(): Boolean =
            this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

        /** Helper для emitter-сайта (показ QR в GroupChatScreen). */
        fun build(groupIdHex: String, inviterHashHex: String, tokenHex: String): String =
            "$SCHEME://$AUTHORITY?gid=${groupIdHex.lowercase()}" +
                "&inviter=${inviterHashHex.lowercase()}" +
                "&token=${tokenHex.lowercase()}"
    }
}
