// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.net.URI

/**
 * CHANNEL-S4 (TASK-159): a channel link, `min://channel?a=<address>&c=<card hash>`.
 * The card hash pins the card version the sender vouches for; the card itself
 * is fetched from the host. On `java.net.URI`, not `android.net.Uri`, so the
 * parser runs on plain JVM (see [ContactUri]).
 */
data class ChannelUri(val channelHex: String, val cardHashHex: String) {

    fun format(): String = "$SCHEME://$AUTHORITY?a=$channelHex&c=$cardHashHex"

    companion object {
        private const val SCHEME = "min"
        private const val AUTHORITY = "channel"

        /** SHA-256 of the signed card, in hex. */
        const val CARD_HASH_HEX_CHARS = 64

        fun parse(raw: String): ChannelUri? {
            val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return null
            if (uri.scheme != SCHEME || uri.authority != AUTHORITY) return null
            val params = (uri.rawQuery ?: return null)
                .split("&")
                .filter { it.contains('=') }
                .associate { it.substringBefore('=') to it.substringAfter('=') }
            val channel = params["a"]?.let(ContactHash::normalize) ?: return null
            val card = params["c"]?.lowercase() ?: return null
            if (card.length != CARD_HASH_HEX_CHARS) return null
            if (!card.all { it in '0'..'9' || it in 'a'..'f' }) return null
            return ChannelUri(channel, card)
        }
    }
}
