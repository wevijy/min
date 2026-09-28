// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.net.InetAddress
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

/**
 * NET-RENDEZVOUS: парсер ссылки на узел (approved format):
 *
 *     min://node?h=<host>&p=<port>&w=<профиль>&k=<pin-hex64>&s=<sni>&id=<hex>&n=<метка>
 *
 * Третья схема того же семейства после [ContactUri] (`min://contact`) и
 * [InviteUri] (`min://invite`), поэтому написана зеркалом: `java.net.URI` +
 * `URLDecoder`, а НЕ `android.net.Uri` (в unit-тестах последний = "stub!").
 *
 * **Одно отличие от двух соседей, и оно намеренное (§3.8.4 п.2).** При дубле
 * ключа `ContactUri.parse:39` и `InviteUri.parse:44` молча берут первый
 * (`if (key in params) continue`). Для контакта это косметика; для узла —
 * уязвимость: `?h=good&h=evil` разные парсеры разрешат по-разному, и человек
 * увидит один адрес, а соединение уйдёт на другой. Здесь **дубль любого
 * ключа отвергает ссылку целиком**, включая дубль ключа неизвестного.
 * Соседние два парсера не трогаем — правило заведено только для `node`.
 *
 * **Порт обязателен, дефолта нет** (§3.8.2 п.1). Это не упущение: общий дефолт
 * сам стал бы сигнатурой — все узлы, чей оператор его не переопределил,
 * оказались бы на одном порту, и блокировать Min можно было бы по номеру.
 *
 * **Что означает отсутствие `k`.** Не «канал не защищён» — тела закрыты
 * PQ-гибридом всегда, независимо от пина. Пин отвечает за камуфляж и за
 * подтверждение узла: TLS без CA и без пина есть шифрование без
 * аутентификации, то есть любой на пути может терминировать соединение на
 * себе. Переписку он не прочитает, но получит полную картину метаданных
 * (кто, когда, сколько) — ту, которую иначе видел бы только оператор, кому
 * человек доверился сознательно. Формулировку «канал не защищён» в UI не
 * использовать: она ложная (§3.8.2 п.2).
 *
 * @return [NodeUri] либо `null` — по любому нарушению правил §3.8.4.
 */
data class NodeUri(
    /** `h` — IPv4-литерал, IPv6 (в ссылке в `%5B…%5D`) или DNS-имя. */
    val host: String,
    /** `p` — 1..65535. Дефолта нет намеренно. */
    val port: Int,
    /** `w` — профиль обёртки с параметрами; `null` ⇒ открытый TCP. */
    val wrapper: String?,
    /** `k` — SHA-256 SPKI, ровно 64 hex в нижнем регистре. */
    val pin: String?,
    /** `s` — SNI; `null` ⇒ соединение без SNI. */
    val sni: String?,
    /** `id` — dest-hash узла ([AddressWidth.HEX_CHARS] hex). Только для почтового узла. */
    val id: String?,
    /** `n` — подпись давшего ссылку, **не** имя узла (§3.8.4 п.7). `""` если нет. */
    val label: String,
) {

    companion object {
        private const val SCHEME = "min"
        private const val AUTHORITY = "node"

        /**
         * Длина пина в hex-символах. 64 = SHA-256 (32 Б) целиком, без усечения:
         * ссылку копипастят, а не диктуют вслух, а усечение хэша — класс,
         * который уже стоил трёх багов на ширине адреса (§3.8.4 п.5).
         * Это константа алгоритма, а не ширина адреса, поэтому литерал здесь
         * уместен — в отличие от [AddressWidth.HEX_CHARS] для `id`.
         */
        private const val PIN_HEX_CHARS = 64

        /** Потолок метки. Длинная метка — материал для подмены UI, не удобство. */
        private const val LABEL_MAX_CHARS = 32

        /** RFC 1035: полное DNS-имя не длиннее 253 байт. */
        private const val HOST_MAX_LEN = 253

        private const val PORT_MIN = 1
        private const val PORT_MAX = 65535

        fun parse(raw: String): NodeUri? {
            val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return null
            if (uri.scheme != SCHEME) return null
            if (uri.authority != AUTHORITY) return null
            val query = uri.rawQuery ?: return null

            // §3.8.4 п.2-3: дубль ЛЮБОГО ключа (в том числе неизвестного)
            // отвергает ссылку целиком. Неизвестный ключ без дубля —
            // игнорируется, иначе формат нерасширяем.
            val params = HashMap<String, String>()
            for (token in query.split("&")) {
                if (token.isEmpty()) continue
                val key = token.substringBefore("=")
                if (key.isEmpty()) return null
                if (key in params) return null
                params[key] = token.substringAfter("=", "")
            }

            return runCatching {
                val host = decode(params["h"] ?: return null)?.takeIf { isValidHost(it) }
                    ?: return null

                val port = (decode(params["p"] ?: return null) ?: return null)
                    .toIntOrNull()
                    ?.takeIf { it in PORT_MIN..PORT_MAX }
                    ?: return null

                val pin = params["k"]?.let { rawPin ->
                    val v = decode(rawPin)?.lowercase() ?: return null
                    if (!isHexOfLength(v, PIN_HEX_CHARS)) return null
                    v
                }

                val id = params["id"]?.let { rawId ->
                    val v = decode(rawId)?.lowercase() ?: return null
                    if (!isHexOfLength(v, AddressWidth.HEX_CHARS)) return null
                    v
                }

                // Пустой `w=`/`s=` — это «поля нет», а не «поле есть и пустое»:
                // пустой профиль обёртки и пустой SNI не значат ничего, и
                // хранить их как Some("") значило бы завести третье состояние.
                val wrapper = params["w"]?.let { decode(it) ?: return null }?.takeIf { it.isNotEmpty() }
                val sni = params["s"]?.let { decode(it) ?: return null }
                    ?.takeIf { it.isNotEmpty() && isValidHost(it) }

                // `s` задан, но невалиден — это ошибка ссылки, а не «SNI нет».
                if (params["s"]?.let { decode(it)?.isNotEmpty() } == true && sni == null) return null

                val label = params["n"]?.let { decode(it) ?: return null }.orEmpty()
                if (label.length > LABEL_MAX_CHARS) return null

                NodeUri(
                    host = host,
                    port = port,
                    wrapper = wrapper,
                    pin = pin,
                    sni = sni,
                    id = id,
                    label = label,
                )
            }.getOrNull()
        }

        private fun decode(v: String): String? =
            runCatching { URLDecoder.decode(v, "UTF-8") }.getOrNull()

        private fun isHexOfLength(v: String, len: Int): Boolean =
            v.length == len && v.all { it in '0'..'9' || it in 'a'..'f' }

        /**
         * §3.8.4 п.4: IPv4-литерал, IPv6-литерал в скобках, либо валидное
         * DNS-имя. Длина по байтам, а не по символам — не-ASCII имя,
         * уложившееся в 253 символа, может не уложиться в 253 байта.
         */
        private fun isValidHost(h: String): Boolean {
            if (h.isEmpty() || h.toByteArray(Charsets.UTF_8).size > HOST_MAX_LEN) return false
            if (h.startsWith("[")) return isBracketedIpv6(h)
            if (isIpv4(h)) return true
            return isDnsName(h)
        }

        private fun isBracketedIpv6(h: String): Boolean {
            if (!h.endsWith("]")) return false
            val inner = h.substring(1, h.length - 1)
            if (inner.isEmpty()) return false
            // Разбор адреса целиком не делаем — довольно того, что это
            // подмножество символов IPv6 и есть хотя бы одно двоеточие.
            // Финальное слово всё равно за resolver'ом при соединении.
            if (!inner.contains(':')) return false
            return inner.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        }

        private fun isIpv4(h: String): Boolean {
            val parts = h.split(".")
            if (parts.size != 4) return false
            return parts.all { p ->
                p.isNotEmpty() && p.length <= 3 && p.all { it in '0'..'9' } &&
                    (p.toIntOrNull() ?: return false) in 0..255 &&
                    // Ведущий ноль — путь к неоднозначности (inet_aton читает
                    // «010» как восьмеричное), поэтому запрещаем явно.
                    (p.length == 1 || p[0] != '0')
            }
        }

        private fun isDnsName(h: String): Boolean {
            val name = h.removeSuffix(".")
            if (name.isEmpty()) return false
            // Голое число без точек — это не имя, а обрубок IPv4 («203»):
            // resolver его примет как адрес, и человек соединится не туда.
            if (name.all { it in '0'..'9' || it == '.' }) return false
            return name.split(".").all { label ->
                label.isNotEmpty() && label.length <= 63 &&
                    label.first() != '-' && label.last() != '-' &&
                    label.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }
            }
        }
    }
}

/**
 * Точка подключения в форме `host:port`, которую ждёт транспорт.
 * IPv6 остаётся в скобках — это и есть стандартная форма записи с портом.
 */
fun NodeUri.endpoint(): String = "$host:$port"

/**
 * Как показать сохранённую строку узла человеку.
 *
 * В списке узлов хранится ровно то, что ввёл пользователь: либо ссылка
 * `min://node?…`, либо старый `host:port` (§3.8.7 — миграция не нужна,
 * запись без `min://` читается как legacy). Показывать сырую ссылку нельзя:
 * она нечитаема, а метка `n` — самое важное в ней для узнавания («от Коли»).
 *
 * Метка показывается как **подпись давшего ссылку**, а не как имя узла
 * (§3.8.4 п.7): иначе это готовый фишинг вида «Официальный узел Min».
 */
fun nodeDisplayName(stored: String): String {
    val uri = NodeUri.parse(stored) ?: return stored
    return if (uri.label.isNotEmpty()) "${uri.label} · ${uri.endpoint()}" else uri.endpoint()
}

/**
 * Адрес для подключения из сохранённой строки. `null` — строка похожа на
 * ссылку, но не разбирается; такую в список не пускаем на этапе добавления,
 * так что здесь это означает испорченные prefs.
 */
fun nodeEndpointOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.endpoint() else stored

/**
 * NET-RENDEZVOUS item 3: `id` для fail-closed проверки узла из той же
 * сохранённой строки, что [nodeEndpointOf]. Отдельная функция, а не
 * расширение сигнатуры [nodeEndpointOf], — та уже покрыта тестами и её
 * caller'у (список узлов, где `id` не нужен) не за что платить лишним полем.
 * `null` — в ссылке не было `id`, либо строка — legacy `host:port` (там
 * `id` не бывает вовсе).
 */
fun nodeExpectIdOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.id else null

/**
 * TASK-99: `w` of the same stored string — the wrapper the connection must
 * go through. Validated on the Rust side, which skips a server with an
 * unusable wrapper rather than connecting to it in the clear.
 */
fun nodeWrapperOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.wrapper else null

/**
 * §3.8.2 п.2: whether the stored node is confirmed on the wire. Only the node
 * key inside `w` (`n1`/`t1`) does that — without it anyone on the path can
 * stand in for the node. Message contents are end-to-end encrypted either way.
 */
fun nodeIsVerified(stored: String): Boolean = nodeWrapperOf(stored) != null

/**
 * TASK-99 §3.8.6: the node key — the `<pub>` of `w=n1.<pub>.…` or
 * `w=t1.<pub>.…`, as an endpoint hint names it. `null` without a wrapper.
 */
fun nodeKeyOf(stored: String): String? =
    nodeWrapperOf(stored)?.split('.')?.getOrNull(1)?.lowercase()

/**
 * TASK-99 §3.8.6: the stored link moved to [endpoint] (`host:port`, IPv6 in
 * brackets). Only `h` and `p` change; every other field stays as it was
 * written. `null` for a legacy `host:port`, an invalid endpoint, or no move.
 */
fun nodeMovedTo(stored: String, endpoint: String): String? {
    val uri = NodeUri.parse(stored) ?: return null
    if (uri.endpoint() == endpoint) return null
    val port = endpoint.substringAfterLast(':', "").toIntOrNull() ?: return null
    val host = endpoint.substringBeforeLast(':')
    val (base, query) = stored.trim().split('?', limit = 2).takeIf { it.size == 2 } ?: return null
    val moved = query.split('&').joinToString("&") { token ->
        when (token.substringBefore('=')) {
            "h" -> "h=" + URLEncoder.encode(host, "UTF-8")
            "p" -> "p=$port"
            else -> token
        }
    }
    return "$base?$moved".takeIf { NodeUri.parse(it)?.endpoint() == endpoint }
}

/** TASK-99: `k` of the same stored string — the SPKI pin of a `t1` node. */
fun nodePinOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.pin else null

/** TASK-99: `s` of the same stored string — the SNI of a `t1` node. */
fun nodeSniOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.sni else null

/**
 * TASK-148: `host` and `port` of an endpoint in the [NodeUri.endpoint] form;
 * a bracketed IPv6 host comes back without brackets. `null` without a port.
 */
fun endpointHostPort(endpoint: String): Pair<String, Int>? {
    val port = endpoint.substringAfterLast(':', "").toIntOrNull() ?: return null
    val host = endpoint.substringBeforeLast(':').removeSurrounding("[", "]")
    return host to port
}

/**
 * TASK-148: whether a peer the node reports (`tcp://<ip>:<port>`, already
 * resolved on the Rust side) is the saved node at [port] whose host resolved
 * to [hostIps]. Compares addresses, not text: IPv6 prints differently on the
 * two sides. The peer host is always a literal, so this never goes to DNS.
 */
fun tcpPeerIs(peerAddr: String, port: Int, hostIps: Collection<InetAddress>): Boolean {
    if (!peerAddr.startsWith("tcp://")) return false
    val (host, peerPort) = endpointHostPort(peerAddr.removePrefix("tcp://")) ?: return false
    if (peerPort != port) return false
    val ip = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return false
    return ip in hostIps
}
