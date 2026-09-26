// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.net.URI
import java.net.URLDecoder

/**
 * Парсер контакт-QR, который показывает `IdentityScreen` (UX-C, скан камерой).
 * Формат — обратная сторона `IdentityScreen.kt:224`:
 *
 *     min://contact?hash=<raw-hex>&name=<Uri.encode(name)>
 *
 * Намеренно на `java.net.URI` + `java.net.URLDecoder`, а НЕ `android.net.Uri`:
 * парсер тестируется plain-JVM (в unit-тестах `android.net.Uri` = "stub!").
 * `Uri.encode` делает percent-encoding (пробел → `%20`, не `+`; UTF-8 для
 * не-ASCII), что `URLDecoder.decode(_, "UTF-8")` корректно инвертирует.
 * Hash делегируется в [ContactHash.normalize] — наследует приём `0x`/групп.
 *
 * Edge: `URLDecoder` трактует голый `+` как пробел; наш эмиттер `Uri.encode`
 * пробел кодирует `%20`, а литерал `+` → `%2B`, поэтому коллизии нет.
 *
 * @return [ContactUri] либо `null`, если scheme≠`min`, authority≠`contact`,
 *   нет/битый `hash`, либо вход — не валидный URI.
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
