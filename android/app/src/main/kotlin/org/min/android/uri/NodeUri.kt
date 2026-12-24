// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import java.net.InetAddress
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import org.min.android.identity.AddressWidth

/**
 * NET-RENDEZVOUS: parser for a node link (approved format):
 *
 *     min://node?h=<host>&p=<port>&w=<profile>&k=<pin-hex64>&s=<sni>&id=<hex>&n=<label>
 *
 * The third scheme of the same family after [ContactUri] (`min://contact`) and
 * [InviteUri] (`min://invite`), so it is written as a mirror: `java.net.URI` +
 * `URLDecoder`, NOT `android.net.Uri` (in unit tests the latter is a "stub!").
 *
 * **One difference from the two neighbours, and it is deliberate (§3.8.4 item 2).** On a duplicate
 * key, `ContactUri.parse:39` and `InviteUri.parse:44` silently take the first one
 * (`if (key in params) continue`). For a contact this is cosmetic; for a node it is a
 * vulnerability: `?h=good&h=evil` is resolved differently by different parsers, and the person
 * sees one address while the connection goes to another. Here **a duplicate of any
 * key rejects the whole link**, including a duplicate of an unknown key.
 * The two neighbouring parsers are not touched — the rule is introduced only for `node`.
 *
 * **The port is mandatory, there is no default** (§3.8.2 item 1). This is not an oversight: a
 * common default
 * would itself become a signature — all nodes whose operator did not override it
 * would end up on one port, and Min could be blocked by its number.
 *
 * **What the absence of `k` means.** It does not mean "the channel is not protected" — the bodies
 * are closed
 * by the PQ hybrid always, regardless of the pin. The pin is responsible for camouflage and for
 * confirming the node: TLS without a CA and without a pin is encryption without
 * authentication, i.e. anyone on the path can terminate the connection on
 * itself. They will not read the correspondence, but they will get the full picture of the metadata
 * (who, when, how much) — the one that otherwise only the operator would see, the one
 * the person trusted consciously. The wording "the channel is not protected" must not be
 * used in the UI: it is false (§3.8.2 item 2).
 *
 * **A list of profiles (TASK-776, `plans/transport-candidates-2026-12.md` §7).** The
 * fields above are profile 0; profile `i` (1…[MAX_PROFILES]−1) is written with the
 * same keys and its number — `h1=&p1=&w1=&k1=&s1=&m1=`. Every road ends at profile 0's
 * node key and keeps its pin and SNI: the person approves profile 0 alone; an unwrapped
 * link carries no second road. `h<i>`/`p<i>` are required;
 * `w<i>`/`k<i>`/`s<i>` absent mean "as profile 0", empty mean "none"; `m<i>` is the
 * network mark ([NetMark]). Numbers run from 1 without a gap, every profile is wrapped
 * or none is, and any break of these rejects the whole link. An app that predates the
 * list skips the numbered keys and reads profile 0 alone.
 *
 * @return [NodeUri] or `null` — for any violation of the §3.8.4 rules.
 */
data class NodeUri(
    /** `h` — an IPv4 literal, IPv6 (in the link as `%5B…%5D`) or a DNS name. */
    val host: String,
    /** `p` — 1..65535. There is deliberately no default. */
    val port: Int,
    /** `w` — the wrapper profile with parameters; `null` ⇒ plain TCP. */
    val wrapper: String?,
    /** `k` — SHA-256 SPKI, exactly 64 hex characters in lower case. */
    val pin: String?,
    /** `s` — SNI; `null` ⇒ connection without SNI. */
    val sni: String?,
    /** `id` — dest hash of the node ([AddressWidth.HEX_CHARS] hex). Only for a propagation node. */
    val id: String?,
    /** `n` — signature of the giver, **not** the node name (§3.8.4 item 7). `""` if none. */
    val label: String,
    /** TASK-776: every road to the node, profile 0 first, in the link's order. */
    val profiles: List<NodeProfile> = listOf(NodeProfile(host, port, wrapper, pin, sni, null)),
) {

    companion object {
        private const val SCHEME = "min"
        private const val AUTHORITY = "node"

        /**
         * The pin length in hex characters. 64 = SHA-256 (32 B) in full, without truncation:
         * links are copy-pasted, not dictated aloud, and truncating a hash is a class of
         * error that has already cost three bugs on the address width (§3.8.4 item 5).
         * This is an algorithm constant, not an address width, so a literal is
         * appropriate here — unlike [AddressWidth.HEX_CHARS] for `id`.
         */
        private const val PIN_HEX_CHARS = 64

        /** Label ceiling. A long label is material for UI spoofing, not a convenience. */
        private const val LABEL_MAX_CHARS = 32

        /** RFC 1035: a full DNS name is no longer than 253 bytes. */
        private const val HOST_MAX_LEN = 253

        private const val PORT_MIN = 1
        private const val PORT_MAX = 65535

        /** TASK-776: most profiles one link carries, profile 0 included (§7.1). */
        const val MAX_PROFILES = 8

        /** A numbered profile key: the field letter and its number, as written. */
        private val PROFILE_KEY = Regex("^([hpwksm])([0-9]+)$")

        fun parse(raw: String): NodeUri? {
            val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return null
            if (uri.scheme != SCHEME) return null
            if (uri.authority != AUTHORITY) return null
            val query = uri.rawQuery ?: return null

            // §3.8.4 item 2-3: a duplicate of ANY key (including an unknown one)
            // rejects the whole link. An unknown key without a duplicate is
            // ignored, otherwise the format cannot be extended.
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

                // An empty `w=`/`s=` means "no field", not "a field that is empty":
                // an empty wrapper profile and an empty SNI mean nothing, and
                // storing them as Some("") would introduce a third state.
                val wrapper = params["w"]?.let { decode(it) ?: return null }?.takeIf { it.isNotEmpty() }
                val sni = params["s"]?.let { decode(it) ?: return null }
                    ?.takeIf { it.isNotEmpty() && isValidHost(it) }

                // `s` is set but invalid — this is an error in the link, not "no SNI".
                if (params["s"]?.let { decode(it)?.isNotEmpty() } == true && sni == null) return null

                val label = params["n"]?.let { decode(it) ?: return null }.orEmpty()
                if (label.length > LABEL_MAX_CHARS) return null

                val mark = params["m"]?.let { NetMark.of(decode(it) ?: return null) ?: return null }
                val first = NodeProfile(host, port, wrapper, pin, sni, mark)
                val profiles = listOf(first) + (numberedProfiles(params, first) ?: return null)

                NodeUri(
                    host = host,
                    port = port,
                    wrapper = wrapper,
                    pin = pin,
                    sni = sni,
                    id = id,
                    label = label,
                    profiles = profiles,
                )
            }.getOrNull()
        }

        /**
         * Profiles 1… of [params] (§7.1), with `w`/`k`/`s` inherited from [first].
         * `null` — the numbered keys break a rule, and the link is refused.
         */
        private fun numberedProfiles(params: Map<String, String>, first: NodeProfile): List<NodeProfile>? {
            val numbers = mutableSetOf<Int>()
            for (key in params.keys) {
                val m = PROFILE_KEY.matchEntire(key) ?: continue
                val digits = m.groupValues[2]
                // `h01` is not `h1`, and `h0` is written `h`: either would let two
                // parsers read one link two ways.
                if (digits.startsWith("0")) return null
                val n = digits.toIntOrNull() ?: return null
                if (n !in 1 until MAX_PROFILES) return null
                numbers += n
            }
            val count = numbers.size
            if (numbers != (1..count).toSet()) return null
            return (1..count).map { n ->
                val host = decode(params["h$n"] ?: return null)?.takeIf { isValidHost(it) } ?: return null
                val port = (decode(params["p$n"] ?: return null) ?: return null)
                    .toIntOrNull()
                    ?.takeIf { it in PORT_MIN..PORT_MAX }
                    ?: return null
                val wrapper = inherited(params["w$n"], first.wrapper) { it } ?: return null
                // Wrapped all or none: a plain road in a wrapped link would carry
                // in the clear what the link promises to wrap (§3.8.2).
                if ((wrapper.value == null) != (first.wrapper == null)) return null
                val pin = inherited(params["k$n"], first.pin) { v ->
                    v.lowercase().takeIf { isHexOfLength(it, PIN_HEX_CHARS) }
                } ?: return null
                val sni = inherited(params["s$n"], first.sni) { v -> v.takeIf { isValidHost(it) } }
                    ?: return null
                val mark = params["m$n"]?.let { NetMark.of(decode(it) ?: return null) ?: return null }
                val road = NodeProfile(host, port, wrapper.value, pin.value, sni.value, mark)
                if (!roadAgrees(first, road)) return null
                road
            }
        }

        /**
         * Whether [road] may stand next to [first] in one link: the consent dialog shows
         * profile 0 alone, so every road must end at the same node key and keep the pin
         * and SNI profile 0 has. The same rule as `road_agrees` in
         * `crates/min-ffi/src/node_link.rs`; `crates/min-ffi/tests/node_links_corpus.txt`
         * holds both parsers to one verdict.
         */
        private fun roadAgrees(first: NodeProfile, road: NodeProfile): Boolean {
            // An unwrapped link has no node key to bind a road to: it carries none.
            val k0 = first.wrapper?.let(::nodeKeyOfWrapper) ?: return false
            if (road.wrapper?.let(::nodeKeyOfWrapper) != k0) return false
            if (first.pin != null && road.pin == null) return false
            if (first.sni != null && road.sni == null) return false
            return true
        }

        private fun nodeKeyOfWrapper(wrapper: String): String? = wrapper.split('.').getOrNull(1)?.lowercase()

        /** A field of a numbered profile; `null` — the value is invalid. */
        private class Field(val value: String?)

        /**
         * A numbered field: absent is [inherit], empty is none, else [check]ed.
         * `null` when [check] refuses it.
         */
        private fun inherited(raw: String?, inherit: String?, check: (String) -> String?): Field? {
            if (raw == null) return Field(inherit)
            val v = decode(raw) ?: return null
            if (v.isEmpty()) return Field(null)
            return Field(check(v) ?: return null)
        }

        private fun decode(v: String): String? =
            runCatching { URLDecoder.decode(v, "UTF-8") }.getOrNull()

        private fun isHexOfLength(v: String, len: Int): Boolean =
            v.length == len && v.all { it in '0'..'9' || it in 'a'..'f' }

        /**
         * §3.8.4 item 4: an IPv4 literal, an IPv6 literal in brackets, or a valid
         * DNS name. The length is in bytes, not characters — a non-ASCII name
         * that fits in 253 characters may not fit in 253 bytes.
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
            // We do not parse the address fully — it is enough that this is
            // a subset of IPv6 characters and there is at least one colon.
            // The final word still belongs to the resolver at connection time.
            if (!inner.contains(':')) return false
            return inner.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        }

        private fun isIpv4(h: String): Boolean {
            val parts = h.split(".")
            if (parts.size != 4) return false
            return parts.all { p ->
                p.isNotEmpty() && p.length <= 3 && p.all { it in '0'..'9' } &&
                    (p.toIntOrNull() ?: return false) in 0..255 &&
                    // A leading zero is a path to ambiguity (inet_aton reads
                    // "010" as octal), so we forbid it explicitly.
                    (p.length == 1 || p[0] != '0')
            }
        }

        private fun isDnsName(h: String): Boolean {
            val name = h.removeSuffix(".")
            if (name.isEmpty()) return false
            // A bare number without dots is not a name but a stub of IPv4 ("203"):
            // the resolver would accept it as an address, and the person would connect to the wrong
            // place.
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
 * TASK-776: one road to a node — profile `i` of a node link (§7.1), with `w`/`k`/`s`
 * already inherited from profile 0.
 */
data class NodeProfile(
    val host: String,
    val port: Int,
    val wrapper: String?,
    val pin: String?,
    val sni: String?,
    /** The network this road is meant for; `null` — any. */
    val mark: NetMark?,
) {
    /** `host:port`, IPv6 in brackets, as [NodeUri.endpoint]. */
    fun endpoint(): String = "$host:$port"
}

/** TASK-776: the network mark of a profile, `m<i>=` (§7.1). */
enum class NetMark(val code: String) {
    /** Only on Wi-Fi. */
    WIFI("w"),

    /** Only on a cellular network. */
    CELL("c"),
    ;

    companion object {
        /** The mark written as [code]; `null` for anything else. */
        fun of(code: String): NetMark? = entries.firstOrNull { it.code == code }
    }
}

/**
 * TASK-776: the profiles of a saved node entry; a legacy `host:port` is one
 * unwrapped profile. Empty when the entry does not parse.
 */
fun nodeProfilesOf(stored: String): List<NodeProfile> =
    if (stored.startsWith("min://")) {
        NodeUri.parse(stored)?.profiles.orEmpty()
    } else {
        endpointHostPort(stored)?.let { (host, port) ->
            listOf(NodeProfile(if (':' in host) "[$host]" else host, port, null, null, null, null))
        }.orEmpty()
    }

/**
 * The connection point in the form `host:port` that the transport expects.
 * IPv6 stays in brackets — that is the standard notation with a port.
 */
fun NodeUri.endpoint(): String = "$host:$port"

/**
 * How to show a saved node string to the person.
 *
 * The node list stores exactly what the user typed: either a link
 * `min://node?…` or the old `host:port` (§3.8.7 — no migration is needed,
 * an entry without `min://` is read as legacy). The raw link must not be shown:
 * it is unreadable, and the label `n` is the most important thing in it for recognition ("from
 * Kolya").
 *
 * The label is shown as the **signature of the giver of the link**, not as the node name
 * (§3.8.4 item 7): otherwise it is a ready-made phishing lure like "Official Min node".
 */
fun nodeDisplayName(stored: String): String {
    val uri = NodeUri.parse(stored) ?: return stored
    return if (uri.label.isNotEmpty()) "${uri.label} · ${uri.endpoint()}" else uri.endpoint()
}

/**
 * The address to connect to from a saved string. `null` — the string looks like
 * a link but does not parse; such a string is not admitted to the list at the add stage,
 * so here it means damaged prefs.
 */
fun nodeEndpointOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.endpoint() else stored

/**
 * NET-RENDEZVOUS item 3: `id` for the fail-closed check of the node from the same
 * saved string as [nodeEndpointOf]. A separate function, not an
 * extension of the signature of [nodeEndpointOf] — that one is already covered by tests, and its
 * caller (the node list, where `id` is not needed) has no reason to pay for an extra field.
 * `null` — the link had no `id`, or the string is the legacy `host:port` (there
 * `id` never exists at all).
 */
fun nodeExpectIdOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.id else null

/**
 * `w` of the same stored string — the wrapper the connection must
 * go through. Validated on the Rust side, which skips a server with an
 * unusable wrapper rather than connecting to it in the clear.
 */
fun nodeWrapperOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.wrapper else null

/**
 * §3.8.2 item 2: whether the stored node is confirmed on the wire. Only the node
 * key inside `w` (`n1`/`t1`) does that — without it anyone on the path can
 * stand in for the node. Message contents are end-to-end encrypted either way.
 */
fun nodeIsVerified(stored: String): Boolean = nodeWrapperOf(stored) != null

/**
 * The node key — the `<pub>` of `w=n1.<pub>.…` or
 * `w=t1.<pub>.…`, as an endpoint hint names it. `null` without a wrapper.
 */
fun nodeKeyOf(stored: String): String? =
    nodeWrapperOf(stored)?.split('.')?.getOrNull(1)?.lowercase()

/**
 * The stored link moved to [endpoint] (`host:port`, IPv6 in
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

/**
 * TASK-878: the saved node at the address a person typed. An IPv6 [host] may
 * come without brackets. Everything else of the link stays, the node key too,
 * so a wrong address never passes for the node. `null` — not an address.
 */
fun nodeWithAddress(stored: String, host: String, port: String): String? {
    val typed = host.trim()
    val h = if (':' in typed && !typed.startsWith("[")) "[$typed]" else typed
    // The parser of links is the one judge of a host and a port.
    val uri = NodeUri.parse(nodeLinkTo(h, port.trim())) ?: return null
    return when {
        !stored.startsWith("min://") -> uri.endpoint()
        nodeEndpointOf(stored) == uri.endpoint() -> stored
        else -> nodeMovedTo(stored, uri.endpoint())
    }
}

/** TASK-878: the link that gives the saved node to another phone; a plain `host:port` becomes one. */
fun nodeShareLink(stored: String): String? {
    if (stored.startsWith("min://")) return stored
    val port = stored.substringAfterLast(':', "")
    return nodeLinkTo(stored.substringBeforeLast(':'), port).takeIf { NodeUri.parse(it) != null }
}

private fun nodeLinkTo(host: String, port: String) =
    "min://node?h=${URLEncoder.encode(host, "UTF-8")}&p=${URLEncoder.encode(port, "UTF-8")}"

/** `k` of the same stored string — the SPKI pin of a `t1` node. */
fun nodePinOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.pin else null

/** `s` of the same stored string — the SNI of a `t1` node. */
fun nodeSniOf(stored: String): String? =
    if (stored.startsWith("min://")) NodeUri.parse(stored)?.sni else null

/**
 * `host` and `port` of an endpoint in the [NodeUri.endpoint] form;
 * a bracketed IPv6 host comes back without brackets. `null` without a port.
 */
fun endpointHostPort(endpoint: String): Pair<String, Int>? {
    val port = endpoint.substringAfterLast(':', "").toIntOrNull() ?: return null
    val host = endpoint.substringBeforeLast(':').removeSurrounding("[", "]")
    return host to port
}

/**
 * Whether a peer the node reports (`tcp://<ip>:<port>`, already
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
