// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import java.net.URI
import java.net.URLDecoder
import org.min.android.identity.ContactHash

/**
 * GROUP-FS F10 S4b: parser for the QR invite URL. Mirror of [ContactUri], the same
 * plain-JVM approach (URLDecoder + java.net.URI), so unit tests do not
 * hit the android.net.Uri stub. Format:
 *
 *     min://invite?gid=<group_id_hex>&inviter=<dest_hex>&key=<ed25519_hex>&token=<token_hex>
 *
 * - `gid` — hex MLS group_id (arbitrary length; the backend caps it at
 *   MAX_GROUP_ID_BYTES=64 on the wire).
 * - `inviter` — LXMF dest-hash of the inviter (width = [AddressWidth], checked
 *   via `ContactHash.normalize`; the grouped form is accepted too, in case we
 *   ever decide to store a QR with spaces).
 * - `key` — 32-byte hex (64 chars) Ed25519 signing key of the inviter.
 * - `token` — 32-byte hex (64 chars) one-shot invite token.
 *
 * `GROUP-FABRICATED-IN-OWNERS-NAME`: `key` is required, and this is a hard cutover.
 * The address is a hash of three keys, and the group owner binding may pair ANY
 * address with ANY signing key; so pinning one address converged on a group
 * fabricated on the owner's behalf. The anchor is the key itself, read by a
 * person from the screen.
 *
 * An old QR (without `key`) is therefore not parsed — see [looksLikeInvite]: the node
 * has no right to guess the key, and "accept without a check" would bring back exactly the
 * hole the field was added to close. The caller tells such a QR apart from garbage and
 * tells the person the invite must be issued again.
 *
 * Invalid (any part) ⇒ `null` (forward-compat: we do not crash).
 */
data class InviteUri(
    val groupIdHex: String,
    val inviterHashHex: String,
    val inviterKeyHex: String,
    val tokenHex: String,
) {
    companion object {
        private const val SCHEME = "min"
        private const val AUTHORITY = "invite"
        private const val TOKEN_HEX_LEN = 64

        /** Ed25519 pubkey = 32 B ⇔ `min_identity::ED25519_PUB_LEN`. */
        private const val KEY_HEX_LEN = 64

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
                val key = params["key"]?.let { URLDecoder.decode(it, "UTF-8") } ?: return null
                if (key.length != KEY_HEX_LEN || !key.all { it.isHex() }) return null
                val tok = params["token"]?.let { URLDecoder.decode(it, "UTF-8") } ?: return null
                if (tok.length != TOKEN_HEX_LEN || !tok.all { it.isHex() }) return null
                InviteUri(
                    groupIdHex = gid.lowercase(),
                    inviterHashHex = inviter.lowercase(),
                    inviterKeyHex = key.lowercase(),
                    tokenHex = tok.lowercase(),
                )
            }.getOrNull()
        }

        /**
         * `min://invite?…`, parsed or not. Needed exactly so that a [parse] refusal
         * does not look like "this is not our QR": an old-format invite stopped
         * parsing, and the person must be told exactly that, not that a 32-char hex
         * address is needed.
         */
        fun looksLikeInvite(raw: String): Boolean {
            val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return false
            return uri.scheme == SCHEME && uri.authority == AUTHORITY
        }

        private fun Char.isHex(): Boolean =
            this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

        /** Helper for the emitter site (showing the QR in GroupChatScreen). */
        fun build(
            groupIdHex: String,
            inviterHashHex: String,
            inviterKeyHex: String,
            tokenHex: String,
        ): String =
            "$SCHEME://$AUTHORITY?gid=${groupIdHex.lowercase()}" +
                "&inviter=${inviterHashHex.lowercase()}" +
                "&key=${inviterKeyHex.lowercase()}" +
                "&token=${tokenHex.lowercase()}"
    }
}
