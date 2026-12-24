// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.identity.AddressWidth
import org.min.android.addrHex

/**
 * NET-RENDEZVOUS: parser for the node link `min://node?…` ([NodeUri]).
 * Pure logic — plain JVM, no Android.
 *
 * The main thing checked here, and NOT present in the two neighbouring parsers:
 * **a duplicate of any key rejects the whole link** (§3.8.4 item 2). Without this
 * `?h=good&h=evil` is resolved differently by different parsers, and the person sees
 * one address while the connection goes to another.
 *
 * `id` is built from [AddressWidth] via [addrHex], not as a literal of 48
 * characters (WIDTH-DRIFT S2: a literal would pin the old width and lie
 * green after the next address widening).
 */
class NodeUriTest {

    private val id = addrHex()
    private val pin = "9f".repeat(32)

    // ── Minimum and full form ───────────────────────────────────────────

    @Test
    fun minimal_host_and_port() {
        val r = NodeUri.parse("min://node?h=203.0.113.7&p=443")
        assertEquals("203.0.113.7", r?.host)
        assertEquals(443, r?.port)
        assertNull(r?.wrapper)
        assertNull(r?.pin)
        assertNull(r?.sni)
        assertNull(r?.id)
        assertEquals("", r?.label)
    }

    @Test
    fun full_form_round_trip() {
        val r = NodeUri.parse(
            "min://node?h=node.example.org&p=443&w=tls&k=$pin&s=node.example.org&id=$id&n=%D0%9A%D0%BE%D0%BB%D1%8F",
        )
        assertEquals("node.example.org", r?.host)
        assertEquals(443, r?.port)
        assertEquals("tls", r?.wrapper)
        assertEquals(pin, r?.pin)
        assertEquals("node.example.org", r?.sni)
        assertEquals(id, r?.id)
        assertEquals("Коля", r?.label)
    }

    /**
     * TASK-627: the link `min serve --role mail` printed, taken verbatim from
     * the CLI (`target/debug/min serve --home … --host 203.0.113.7 --role mail`).
     * The two parsers of one format are checked against each other here, not
     * each against its own idea of it.
     */
    @Test
    fun the_link_min_serve_prints_parses() {
        val link = "min://node?h=203.0.113.7&p=30331&w=t1.f300a356b7b7ab8967d7f516fc334d4489470a2277fb4a7580dea29cf5fde35a.70-484.31-230.2-4.38-189&k=6d33687c2069240f216b7db7da46edc3897f01e988dacc68011a456d6cf5714a&id=756d7b31b3461f1ff2a585faac05499db15f5953ba52b84b"
        val r = NodeUri.parse(link)
        assertNotNull(r)
        assertEquals("203.0.113.7", r?.host)
        assertEquals(30331, r?.port)
        assertEquals("t1.f300a356b7b7ab8967d7f516fc334d4489470a2277fb4a7580dea29cf5fde35a.70-484.31-230.2-4.38-189", r?.wrapper)
        assertEquals("6d33687c2069240f216b7db7da46edc3897f01e988dacc68011a456d6cf5714a", r?.pin)
        assertEquals(AddressWidth.HEX_CHARS, r?.id?.length)
        assertTrue(nodeIsVerified(link))
    }

    // ── Scheme and authority ────────────────────────────────────────────

    @Test
    fun wrong_scheme_is_null() {
        assertNull(NodeUri.parse("https://node?h=203.0.113.7&p=443"))
    }

    @Test
    fun wrong_authority_is_null() {
        assertNull(NodeUri.parse("min://contact?h=203.0.113.7&p=443"))
    }

    @Test
    fun garbage_is_null() {
        assertNull(NodeUri.parse("не ссылка вовсе"))
        assertNull(NodeUri.parse(""))
    }

    // ── §3.8.4 item 2: a duplicate key rejects the whole link ───────────

    @Test
    fun duplicate_host_rejects_whole_link() {
        // Exactly the case the rule was introduced for: the person sees
        // the first host, while another parser could take the last one.
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&h=198.51.100.9"))
    }

    @Test
    fun duplicate_port_rejects_whole_link() {
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&p=8443"))
    }

    @Test
    fun duplicate_pin_rejects_whole_link() {
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&k=$pin&k=$pin"))
    }

    @Test
    fun duplicate_unknown_key_also_rejects() {
        // §3.8.4 item 3: an unknown key is ignored, but its DUPLICATE still
        // rejects — otherwise the rule is bypassed by renaming a field.
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&zz=1&zz=2"))
    }

    @Test
    fun unknown_key_without_duplicate_is_ignored() {
        val r = NodeUri.parse("min://node?h=203.0.113.7&p=443&future=whatever")
        assertNotNull(r)
        assertEquals(443, r?.port)
    }

    // ── Port: mandatory, no default ─────────────────────────────────────

    @Test
    fun missing_port_is_null() {
        // There is deliberately no default: a common default would itself become a signature.
        assertNull(NodeUri.parse("min://node?h=203.0.113.7"))
    }

    @Test
    fun missing_host_is_null() {
        assertNull(NodeUri.parse("min://node?p=443"))
    }

    @Test
    fun port_out_of_range_is_null() {
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=0"))
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=65536"))
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=-1"))
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=abc"))
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p="))
    }

    @Test
    fun port_bounds_are_inclusive() {
        assertEquals(1, NodeUri.parse("min://node?h=203.0.113.7&p=1")?.port)
        assertEquals(65535, NodeUri.parse("min://node?h=203.0.113.7&p=65535")?.port)
    }

    // ── Key: exactly 64 hex, no truncation ──────────────────────────────

    @Test
    fun pin_must_be_exactly_64_hex() {
        val short = "9f".repeat(31)
        val long = "9f".repeat(33)
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&k=$short"))
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&k=$long"))
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&k=" + "zz".repeat(32)))
    }

    @Test
    fun pin_uppercase_is_normalised_to_lower() {
        val r = NodeUri.parse("min://node?h=203.0.113.7&p=443&k=" + "9F".repeat(32))
        assertEquals(pin, r?.pin)
    }

    // ── id: width from AddressWidth, checked against the responder ──────

    @Test
    fun id_must_match_address_width() {
        val short = id.dropLast(2)
        val long = id + "ab"
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&id=$short"))
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&id=$long"))
    }

    @Test
    fun id_uppercase_is_normalised_to_lower() {
        val r = NodeUri.parse("min://node?h=203.0.113.7&p=443&id=" + id.uppercase())
        assertEquals(id, r?.id)
    }

    // ── Host ─────────────────────────────────────────────────────────────

    @Test
    fun ipv6_in_brackets_is_accepted() {
        // In the link the brackets are percent-encoded: %5B…%5D.
        val r = NodeUri.parse("min://node?h=%5B2001%3Adb8%3A%3A1%5D&p=443")
        assertEquals("[2001:db8::1]", r?.host)
    }

    @Test
    fun ipv4_with_leading_zero_is_null() {
        // inet_aton reads "010" as octal — an ambiguity that
        // leads the person to the wrong address.
        assertNull(NodeUri.parse("min://node?h=203.0.113.010&p=443"))
    }

    @Test
    fun bare_number_host_is_null() {
        // A resolver will accept "203" as an address, and the connection will go to the wrong
        // place.
        assertNull(NodeUri.parse("min://node?h=203&p=443"))
    }

    @Test
    fun dns_name_edge_cases() {
        assertNotNull(NodeUri.parse("min://node?h=a.b&p=443"))
        assertNotNull(NodeUri.parse("min://node?h=node.example.org.&p=443"))
        assertNull(NodeUri.parse("min://node?h=-bad.example.org&p=443"))
        assertNull(NodeUri.parse("min://node?h=bad-.example.org&p=443"))
        assertNull(NodeUri.parse("min://node?h=имя.example.org&p=443"))
        assertNull(NodeUri.parse("min://node?h=a..b&p=443"))
    }

    @Test
    fun host_longer_than_253_bytes_is_null() {
        val label = "a".repeat(63)
        val tooLong = List(5) { label }.joinToString(".")
        assertNull(NodeUri.parse("min://node?h=$tooLong&p=443"))
    }

    // ── Label ───────────────────────────────────────────────────────────

    @Test
    fun label_at_limit_is_accepted_and_over_limit_is_null() {
        val at = "a".repeat(32)
        val over = "a".repeat(33)
        assertEquals(at, NodeUri.parse("min://node?h=203.0.113.7&p=443&n=$at")?.label)
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&n=$over"))
    }

    @Test
    fun label_is_percent_decoded() {
        // The emitter is Uri.encode: space → %20, literal "+" → %2B; there are no collisions with
        // the "+ = space" reading of URLDecoder.
        assertEquals("Коля дома", NodeUri.parse("min://node?h=203.0.113.7&p=443&n=%D0%9A%D0%BE%D0%BB%D1%8F%20%D0%B4%D0%BE%D0%BC%D0%B0")?.label)
        assertEquals("a+b", NodeUri.parse("min://node?h=203.0.113.7&p=443&n=a%2Bb")?.label)
    }

    // ── Empty optional fields ───────────────────────────────────────────

    @Test
    fun empty_wrapper_and_sni_read_as_absent() {
        val r = NodeUri.parse("min://node?h=203.0.113.7&p=443&w=&s=")
        assertNotNull(r)
        assertNull(r?.wrapper)
        assertNull(r?.sni)
    }

    @Test
    fun invalid_sni_is_null_not_silently_dropped() {
        // `s` is set and invalid — this is an error in the link. Silently dropping it to null
        // would mean connecting with a different SNI than written.
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&s=-bad-"))
    }

    // ── Storage and display (NetSettingsScreen) ─────────────────────────

    @Test
    fun endpoint_keeps_ipv6_brackets() {
        val r = NodeUri.parse("min://node?h=%5B2001%3Adb8%3A%3A1%5D&p=443")!!
        assertEquals("[2001:db8::1]:443", r.endpoint())
    }

    @Test
    fun legacy_host_port_passes_through_unchanged() {
        // §3.8.7: an entry without `min://` is read as the old format — no
        // storage migration is needed, and it must not break anything.
        assertEquals("203.0.113.7:4242", nodeEndpointOf("203.0.113.7:4242"))
        assertEquals("203.0.113.7:4242", nodeDisplayName("203.0.113.7:4242"))
    }

    @Test
    fun link_is_shown_by_label_not_raw_uri() {
        // The raw link in the list is unreadable; the label "from whom" is what
        // the person recognises the node by. But exactly as the signature of the giver (§3.8.4 item
        // 7).
        val link = "min://node?h=203.0.113.7&p=443&n=%D0%9A%D0%BE%D0%BB%D1%8F"
        assertEquals("Коля · 203.0.113.7:443", nodeDisplayName(link))
        assertEquals("203.0.113.7:443", nodeEndpointOf(link))
    }

    @Test
    fun link_without_label_shows_endpoint() {
        assertEquals("203.0.113.7:443", nodeDisplayName("min://node?h=203.0.113.7&p=443"))
    }

    @Test
    fun broken_link_yields_no_endpoint() {
        // The dialog validator does not let a broken link into the list; here it
        // means damaged prefs — connecting at random is not allowed.
        assertNull(nodeEndpointOf("min://node?h=203.0.113.7"))
    }

    // ── NET-RENDEZVOUS item 3: id together with the endpoint (nodeExpectIdOf) ──────

    @Test
    fun expect_id_extracted_alongside_endpoint() {
        val link = "min://node?h=203.0.113.7&p=443&id=$id"
        assertEquals("203.0.113.7:443", nodeEndpointOf(link))
        assertEquals(id, nodeExpectIdOf(link))
    }

    @Test
    fun expect_id_absent_when_link_has_no_id() {
        assertNull(nodeExpectIdOf("min://node?h=203.0.113.7&p=443"))
    }

    @Test
    fun expect_id_absent_for_legacy_host_port() {
        // Legacy `host:port` carries no `id` at all — not to be confused with "a link
        // is broken": this is not min://, so we do not even try to parse it as a link.
        assertNull(nodeExpectIdOf("203.0.113.7:4242"))
    }

    @Test
    fun expect_id_null_for_broken_link() {
        // The same broken link as in broken_link_yields_no_endpoint — the id
        // must not be returned separately from the endpoint.
        assertNull(nodeExpectIdOf("min://node?h=203.0.113.7"))
    }

    // ── w together with the endpoint (nodeWrapperOf) ────────────────────

    @Test
    fun wrapper_extracted_alongside_endpoint() {
        val w = "n1.${"ab".repeat(32)}.16-64.0-32.0-2.15-60"
        val link = "min://node?h=203.0.113.7&p=443&w=$w"
        assertEquals("203.0.113.7:443", nodeEndpointOf(link))
        assertEquals(w, nodeWrapperOf(link))
    }

    @Test
    fun wrapper_absent_without_w_and_for_legacy_host_port() {
        assertNull(nodeWrapperOf("min://node?h=203.0.113.7&p=443"))
        assertNull(nodeWrapperOf("203.0.113.7:4242"))
    }

    @Test
    fun t1_pin_and_sni_extracted_alongside_the_wrapper() {
        val w = "t1.${"ab".repeat(32)}.16-64.0-32.0-2.15-60"
        val k = "9f".repeat(32)
        val link = "min://node?h=203.0.113.7&p=443&w=$w&k=$k&s=example.org"
        assertEquals(w, nodeWrapperOf(link))
        assertEquals(k, nodePinOf(link))
        assertEquals("example.org", nodeSniOf(link))
        assertNull(nodePinOf("203.0.113.7:4242"))
        assertNull(nodeSniOf("min://node?h=203.0.113.7&p=443&w=$w"))
    }

    /** §3.8.2 item 2: only the key inside `w` confirms the node; `id` and `k` alone do not. */
    @Test
    fun only_a_wrapper_makes_a_node_verified() {
        val key = "ab".repeat(32)
        assertTrue(nodeIsVerified("min://node?h=203.0.113.7&p=443&w=n1.$key.16-64.0-32.0-2.15-60"))
        assertTrue(nodeIsVerified("min://node?h=203.0.113.7&p=443&w=t1.$key.16-64.0-32.0-2.15-60"))
        assertFalse(nodeIsVerified("min://node?h=203.0.113.7&p=443&id=${"cd".repeat(24)}"))
        assertFalse(nodeIsVerified("203.0.113.7:4242"))
        assertFalse(nodeIsVerified("min://node?h=203.0.113.7"))
    }

    /** §3.8.6: the node key is the `<pub>` of `w`, whatever the profile. */
    @Test
    fun node_key_is_the_pub_of_the_wrapper() {
        val key = "ab".repeat(32)
        assertEquals(key, nodeKeyOf("min://node?h=203.0.113.7&p=443&w=t1.$key.16-64.0-32.0-2.15-60"))
        assertEquals(null, nodeKeyOf("min://node?h=203.0.113.7&p=443"))
        assertEquals(null, nodeKeyOf("203.0.113.7:4242"))
    }

    /** §3.8.6: a hint moves only `h`/`p`; the key, pin, id and label stay. */
    @Test
    fun a_moved_node_keeps_every_field_but_its_address() {
        val w = "t1.${"ab".repeat(32)}.16-64.0-32.0-2.15-60"
        val k = "cd".repeat(32)
        val id = "ef".repeat(AddressWidth.BYTES)
        val link = "min://node?h=203.0.113.7&p=443&w=$w&k=$k&s=example.org&id=$id&n=Kolya"

        val v4 = NodeUri.parse(nodeMovedTo(link, "198.51.100.4:8443")!!)!!
        assertEquals(NodeUri("198.51.100.4", 8443, w, k, "example.org", id, "Kolya"), v4)

        val v6 = NodeUri.parse(nodeMovedTo(link, "[2001:db8::1]:4242")!!)!!
        assertEquals("[2001:db8::1]:4242", v6.endpoint())
        assertEquals(w, v6.wrapper)

        assertEquals(null, nodeMovedTo(link, "203.0.113.7:443"))
        assertEquals(null, nodeMovedTo("203.0.113.7:443", "198.51.100.4:8443"))
        assertEquals(null, nodeMovedTo(link, "not an endpoint"))
    }

    /** TASK-878: an address typed on the node's page moves the node and nothing else. */
    @Test
    fun a_typed_address_moves_the_node() {
        val link = "min://node?h=203.0.113.7&p=443&w=$w&k=$pin&n=Kolya"
        assertEquals("min://node?h=node.example.org&p=8443&w=$w&k=$pin&n=Kolya", nodeWithAddress(link, " node.example.org ", "8443"))
        assertEquals("[2001:db8::1]:443", nodeEndpointOf(nodeWithAddress(link, "2001:db8::1", "443")!!))
        assertEquals(link, nodeWithAddress(link, "203.0.113.7", "443"))
        // A plain address stays plain.
        assertEquals("[2001:db8::1]:443", nodeWithAddress("10.0.0.1:4242", "2001:db8::1", "443"))

        for ((host, port) in listOf("" to "443", "a b" to "443", "203.0.113.7" to "0", "203.0.113.7" to "", "h&id=1" to "443")) {
            assertEquals("$host $port", null, nodeWithAddress(link, host, port))
            assertEquals("$host $port", null, nodeWithAddress("10.0.0.1:4242", host, port))
        }
    }

    /** TASK-878: what is shared is what the other phone's "Add node" takes. */
    @Test
    fun a_saved_node_is_shared_as_a_link() {
        val link = "min://node?h=203.0.113.7&p=443&w=$w&n=Kolya"
        assertEquals(link, nodeShareLink(link))
        assertEquals("[2001:db8::1]:4242", NodeUri.parse(nodeShareLink("[2001:db8::1]:4242")!!)?.endpoint())
        assertEquals(null, nodeShareLink("no port"))
    }

    // ── TASK-776: a list of profiles (plans/transport-candidates-2026-12.md §7) ──

    private val w = "t1.${"ab".repeat(32)}.16-64.0-32.0-2.15-60"
    private val base = "min://node?h=203.0.113.7&p=24123&w=$w&k=$pin"

    /** The old link is a list of one profile, read as before. */
    @Test
    fun an_old_link_is_one_profile() {
        val r = NodeUri.parse(base)!!
        assertEquals(listOf(NodeProfile("203.0.113.7", 24123, w, pin, null, null)), r.profiles)
    }

    /** Numbered profiles inherit `w`/`k`/`s` and carry their own port and mark. */
    @Test
    fun numbered_profiles_inherit_the_wrapper_and_carry_their_own_port() {
        val r = NodeUri.parse("$base&s=example.org&h1=203.0.113.7&p1=443&m1=w&h2=%5B2001%3Adb8%3A%3A17%5D&p2=24123&m=c")!!
        assertEquals(3, r.profiles.size)
        assertEquals(NodeProfile("203.0.113.7", 24123, w, pin, "example.org", NetMark.CELL), r.profiles[0])
        assertEquals(NodeProfile("203.0.113.7", 443, w, pin, "example.org", NetMark.WIFI), r.profiles[1])
        assertEquals(NodeProfile("[2001:db8::17]", 24123, w, pin, "example.org", null), r.profiles[2])
        // Profile 0 stays in the old fields, for every caller that predates the list.
        assertEquals("203.0.113.7:24123", r.endpoint())
    }

    /**
     * The dialog shows profile 0 alone, so a road may not lead elsewhere: another node
     * key, a dropped pin or SNI refuse the whole link. Its own pin for the same key is
     * fine — the node key inside still proves the node.
     */
    @Test
    fun every_road_ends_at_the_node_of_profile_0() {
        val other = "t1.${"cd".repeat(32)}.16-64.0-32.0-2.15-60"
        val k2 = "ee".repeat(32)
        assertNull(NodeUri.parse("$base&h1=198.51.100.9&p1=8443&w1=$other"))
        assertNull(NodeUri.parse("$base&h1=198.51.100.9&p1=8443&k1="))
        assertNull(NodeUri.parse("$base&s=example.org&h1=198.51.100.9&p1=8443&s1="))
        val r = NodeUri.parse("$base&h1=198.51.100.9&p1=8443&k1=$k2")!!
        assertEquals(NodeProfile("198.51.100.9", 8443, w, k2, null, null), r.profiles[1])
    }

    /**
     * The corpus the Rust parser reads too (`crates/min-ffi/src/node_link.rs`): one
     * verdict per link on both sides, so a link the dialog approves is the link the
     * core connects.
     */
    @Test
    fun kotlin_reads_the_node_link_corpus_as_rust_does() {
        val corpus = listOf("../../crates", "../crates", "crates")
            .map { java.io.File(it, "min-ffi/tests/node_links_corpus.txt") }
            .firstOrNull { it.isFile }
        assertNotNull("corpus not found (cwd=${java.io.File(".").absolutePath})", corpus)
        var ok = 0
        var no = 0
        for (line in corpus!!.readLines().map { it.trim() }) {
            if (line.isEmpty() || line.startsWith("#")) continue
            val verdict = line.substringBefore(' ')
            val link = line.substringAfter(' ')
            when (verdict) {
                "ok" -> { assertNotNull("refused: $link", NodeUri.parse(link)); ok++ }
                "no" -> { assertNull("accepted: $link", NodeUri.parse(link)); no++ }
                else -> error("verdict $verdict")
            }
        }
        // A counter of what was read: an empty corpus would pass every line.
        assertTrue("corpus read: ok=$ok no=$no", ok >= 5 && no >= 10)
    }

    /** Every break of the numbering rules refuses the whole link. */
    @Test
    fun broken_numbering_refuses_the_link() {
        val broken = listOf(
            "$base&h2=198.51.100.9&p2=443", // a gap: no profile 1
            "$base&h1=198.51.100.9", // no port
            "$base&p1=443", // no host
            "$base&h1=198.51.100.9&p1=443&k2=$pin", // a field of a profile that is not there
            "$base&h01=198.51.100.9&p01=443", // a leading zero
            "$base&h0=198.51.100.9&p0=443", // profile 0 has no number
            "$base&h1=198.51.100.9&p1=443&m1=x", // an unknown mark
            "$base&m=wifi", // a mark is one letter
            "$base&h1=198.51.100.9&p1=443&w1=", // a plain road in a wrapped link
            "min://node?h=203.0.113.7&p=4242&h1=198.51.100.9&p1=443&w1=$w", // a wrapped road in a plain one
            "$base&h1=198.51.100.9&p1=443&k1=xyz", // a bad pin
            "$base&h1=198.51.100.9&p1=443&h1=198.51.100.10", // a duplicate numbered key
            "$base&h1=198.51.100.9&p1=70000", // a port out of range
        )
        for (link in broken) assertNull(link, NodeUri.parse(link))
        // Counterfactual: the same base with a correct profile 1 parses.
        assertNotNull(NodeUri.parse("$base&h1=198.51.100.9&p1=443"))
    }

    @Test
    fun at_most_eight_profiles() {
        val seven = (1..7).joinToString("") { "&h$it=198.51.100.$it&p$it=443" }
        assertEquals(NodeUri.MAX_PROFILES, NodeUri.parse("$base$seven")?.profiles?.size)
        assertNull(NodeUri.parse("$base$seven&h8=198.51.100.8&p8=443"))
    }

    /** An app that predates the list reads profile 0: the numbered keys are unknown to it. */
    @Test
    fun numbered_keys_do_not_touch_profile_0() {
        val r = NodeUri.parse("$base&h1=198.51.100.9&p1=443")!!
        assertEquals(NodeUri.parse(base)!!.copy(profiles = r.profiles), r)
    }

    @Test
    fun a_legacy_entry_is_one_plain_profile() {
        assertEquals(listOf(NodeProfile("203.0.113.7", 4242, null, null, null, null)), nodeProfilesOf("203.0.113.7:4242"))
        assertEquals("[2001:db8::1]:4242", nodeProfilesOf("[2001:db8::1]:4242").single().endpoint())
        assertEquals(2, nodeProfilesOf("$base&h1=198.51.100.9&p1=443").size)
    }
}
