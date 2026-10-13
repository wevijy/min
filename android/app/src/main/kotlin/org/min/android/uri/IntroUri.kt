// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import java.net.URI
import java.util.Base64

/**
 * ONBOARD-1: the carrier of a contact card is a text link. Format:
 *
 *     min://intro?c=<contact card in base64url, without padding>
 *
 * The fourth scheme of the family after [ContactUri] (`min://contact`), [InviteUri]
 * (`min://invite`) and [NodeUri] (`min://node`), written the same plain-JVM way:
 * `java.net.URI` + `java.util.Base64`, NOT `android.net.Uri` and NOT
 * `android.util.Base64` — both Android classes answer "stub!" in unit tests.
 *
 * **Why it exists when there is already a QR.** A QR carries only the address and name
 * ([ContactUri]),
 * so "showed the QR, walked off, writing" works only while the peer is nearby.
 * A contact card carries the key material in full, and it does not fit into a QR:
 * 7058 B + up to 64 B of name (`INTRO_CARD_FIXED_LEN`,
 * `crates/min-node/src/pq_bundle_session.rs:622`) against the 2953 B ceiling of
 * a QR v40 in binary/L. Base64url inflates this to ~9.5k characters — too many
 * for a picture, fine for "copy and send".
 *
 * ⚠️ **The card is not verified by this class.** Here there is only transport: URI → bytes
 * and back. The magic, the version, the lengths, both signatures, and the fact that the
 * address is recomputed
 * from the keys are checked by `intro_card_import` → `bind_verified_intro_card`
 * (`crates/min-node/src/pq_bundle_session.rs:554`). Duplicating these
 * constants here would give the card format a second owner,
 * who would silently drift apart from the first.
 *
 * The material in the link is public — exactly what already goes out with the announce —
 * so the clipboard here is not the same thing as the recovery phrase
 * (`KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE` is about that one, not this).
 *
 * Invalid (any part) ⇒ `null`, with no exception outwards.
 */
object IntroUri {
    private const val SCHEME = "min"
    private const val AUTHORITY = "intro"
    private const val PARAM = "c"

    /**
     * Build a link from the bytes of a contact card, as `intro_card_export` returned them.
     *
     * Base64url (RFC 4648 §5) was chosen not for beauty: its alphabet
     * `A-Za-z0-9-_` is fully legal in a query, so percent-encoding is not
     * needed and the link does not swell a second time. The padding is dropped — `=` in a query
     * is readable but superfluous.
     */
    fun build(card: ByteArray): String =
        "$SCHEME://$AUTHORITY?$PARAM=" + Base64.getUrlEncoder().withoutPadding().encodeToString(card)

    /**
     * Parse a link back into the bytes of a contact card.
     *
     * A repeated key is rejected, not "the first one wins" as in [ContactUri]:
     * there a duplicate would mean a dispute over a harmless label, here over the key
     * material itself, and there is no reason to silently pick one of the two cards. It mirrors
     * [NodeUri], where a duplicate pin is rejected for the same reason.
     */
    fun parse(raw: String): ByteArray? {
        val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return null
        if (uri.scheme != SCHEME) return null
        if (uri.authority != AUTHORITY) return null
        val query = uri.rawQuery ?: return null

        var value: String? = null
        for (token in query.split("&")) {
            if (token.isEmpty()) continue
            val key = token.substringBefore("=")
            if (key != PARAM) continue
            if (value != null) return null // duplicate `c` — rejected
            value = token.substringAfter("=", "")
        }
        val encoded = value ?: return null
        if (encoded.isEmpty()) return null

        // getUrlDecoder is strict about the alphabet: it will not accept `+` and `/` from
        // plain base64,
        // and that is exactly what is needed — a foreign format must not silently
        // get through to the verifier.
        val card = runCatching { Base64.getUrlDecoder().decode(encoded) }.getOrNull() ?: return null
        return if (card.isEmpty()) null else card
    }
}
