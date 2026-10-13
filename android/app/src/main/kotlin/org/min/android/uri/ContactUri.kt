// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import java.net.URI
import java.net.URLDecoder
import org.min.android.identity.ContactHash

/**
 * Parser of the contact QR shown by `IdentityScreen` (UX-C, scanned by the camera).
 * Format — the reverse side of `IdentityScreen.kt:224`:
 *
 *     min://contact?hash=<raw-hex>&name=<Uri.encode(name)>
 *
 * Deliberately on `java.net.URI` + `java.net.URLDecoder`, NOT `android.net.Uri`:
 * the parser is tested on plain JVM (in unit tests `android.net.Uri` = "stub!").
 * `Uri.encode` does percent-encoding (space → `%20`, not `+`; UTF-8 for
 * non-ASCII), which `URLDecoder.decode(_, "UTF-8")` inverts correctly.
 * The hash is delegated to [ContactHash.normalize] — it inherits the handling of `0x`/groups.
 *
 * Edge: `URLDecoder` treats a bare `+` as a space; our `Uri.encode` emitter
 * encodes a space as `%20`, and a literal `+` → `%2B`, so there is no collision.
 *
 * @return [ContactUri], or `null` if scheme≠`min`, authority≠`contact`,
 *   the `hash` is missing/broken, or the input is not a valid URI.
 */
data class ContactUri(val hash: String, val name: String) {

    companion object {
        private const val SCHEME = "min"
        private const val AUTHORITY = "contact"

        fun parse(raw: String): ContactUri? {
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
                val hashRaw = params["hash"] ?: return null
                val hash = ContactHash.normalize(
                    URLDecoder.decode(hashRaw, "UTF-8"),
                ) ?: return null
                val name = params["name"]
                    ?.let { URLDecoder.decode(it, "UTF-8") }
                    .orEmpty()
                ContactUri(hash, name)
            }.getOrNull()
        }
    }
}
