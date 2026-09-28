// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * NET-RENDEZVOUS: парсер ссылки на узел `min://node?…` ([NodeUri]).
 * Чистая логика — plain JVM, без Android.
 *
 * Главное, что здесь проверяется и чего НЕТ у соседних двух парсеров:
 * **дубль любого ключа отвергает ссылку целиком** (§3.8.4 п.2). Без этого
 * `?h=good&h=evil` разные парсеры разрешают по-разному, и человек видит
 * один адрес, а соединение уходит на другой.
 *
 * `id` строится из [AddressWidth] через [addrHex], а не литералом на 48
 * символов (WIDTH-DRIFT S2: литерал зафиксировал бы старую ширину и врал бы
 * зелёным после следующего расширения адреса).
 */
class NodeUriTest {

    private val id = addrHex()
    private val pin = "9f".repeat(32)

    // ── Минимум и полная форма ───────────────────────────────────────────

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

    // ── Схема и authority ────────────────────────────────────────────────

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

    // ── §3.8.4 п.2: дубль ключа отвергает ссылку целиком ─────────────────

    @Test
    fun duplicate_host_rejects_whole_link() {
        // Ровно тот случай, ради которого правило заведено: человек видит
        // первый host, а другой парсер мог бы взять последний.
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
        // §3.8.4 п.3: неизвестный ключ игнорируется, но его ДУБЛЬ всё равно
        // отвергает — иначе правило обходится переименованием поля.
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&zz=1&zz=2"))
    }

    @Test
    fun unknown_key_without_duplicate_is_ignored() {
        val r = NodeUri.parse("min://node?h=203.0.113.7&p=443&future=whatever")
        assertNotNull(r)
        assertEquals(443, r?.port)
    }

    // ── Порт: обязателен, дефолта нет ────────────────────────────────────

    @Test
    fun missing_port_is_null() {
        // Дефолта нет намеренно: общий дефолт сам стал бы сигнатурой.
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

    // ── Пин: ровно 64 hex, без усечения ──────────────────────────────────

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

    // ── id: ширина из AddressWidth, сверяется с ответившим ───────────────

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
        // В ссылке скобки percent-кодируются: %5B…%5D.
        val r = NodeUri.parse("min://node?h=%5B2001%3Adb8%3A%3A1%5D&p=443")
        assertEquals("[2001:db8::1]", r?.host)
    }

    @Test
    fun ipv4_with_leading_zero_is_null() {
        // inet_aton читает «010» как восьмеричное — неоднозначность, которая
        // приводит человека не на тот адрес.
        assertNull(NodeUri.parse("min://node?h=203.0.113.010&p=443"))
    }

    @Test
    fun bare_number_host_is_null() {
        // «203» resolver примет как адрес, и соединение уйдёт не туда.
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

    // ── Метка ────────────────────────────────────────────────────────────

    @Test
    fun label_at_limit_is_accepted_and_over_limit_is_null() {
        val at = "a".repeat(32)
        val over = "a".repeat(33)
        assertEquals(at, NodeUri.parse("min://node?h=203.0.113.7&p=443&n=$at")?.label)
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&n=$over"))
    }

    @Test
    fun label_is_percent_decoded() {
        // Эмиттер — Uri.encode: пробел → %20, литерал «+» → %2B, коллизии с
        // трактовкой «+ = пробел» у URLDecoder нет.
        assertEquals("Коля дома", NodeUri.parse("min://node?h=203.0.113.7&p=443&n=%D0%9A%D0%BE%D0%BB%D1%8F%20%D0%B4%D0%BE%D0%BC%D0%B0")?.label)
        assertEquals("a+b", NodeUri.parse("min://node?h=203.0.113.7&p=443&n=a%2Bb")?.label)
    }

    // ── Пустые необязательные поля ───────────────────────────────────────

    @Test
    fun empty_wrapper_and_sni_read_as_absent() {
        val r = NodeUri.parse("min://node?h=203.0.113.7&p=443&w=&s=")
        assertNotNull(r)
        assertNull(r?.wrapper)
        assertNull(r?.sni)
    }

    @Test
    fun invalid_sni_is_null_not_silently_dropped() {
        // `s` задан и невалиден — это ошибка ссылки. Молча уронить его в null
        // значило бы соединиться с другим SNI, чем написано.
        assertNull(NodeUri.parse("min://node?h=203.0.113.7&p=443&s=-bad-"))
    }

    // ── Хранение и показ (NetSettingsScreen) ─────────────────────────────

    @Test
    fun endpoint_keeps_ipv6_brackets() {
        val r = NodeUri.parse("min://node?h=%5B2001%3Adb8%3A%3A1%5D&p=443")!!
        assertEquals("[2001:db8::1]:443", r.endpoint())
    }

    @Test
    fun legacy_host_port_passes_through_unchanged() {
        // §3.8.7: запись без `min://` читается как старый формат — миграции
        // хранилища не требуется, и она не должна ничего ломать.
        assertEquals("203.0.113.7:4242", nodeEndpointOf("203.0.113.7:4242"))
        assertEquals("203.0.113.7:4242", nodeDisplayName("203.0.113.7:4242"))
    }

    @Test
    fun link_is_shown_by_label_not_raw_uri() {
        // Сырая ссылка в списке нечитаема; метка «от кого» — то, по чему
        // человек узнаёт узел. Но именно как подпись давшего (§3.8.4 п.7).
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
        // Битую ссылку в список не пускает валидатор диалога; здесь это
        // означает испорченные prefs — подключаться наугад нельзя.
        assertNull(nodeEndpointOf("min://node?h=203.0.113.7"))
    }

    // ── NET-RENDEZVOUS item 3: id вместе с endpoint (nodeExpectIdOf) ──────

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
        // Legacy `host:port` не несёт `id` вовсе — не путать с «ссылка
        // сломана»: это не min://, значит и парсить как ссылку не пытаемся.
        assertNull(nodeExpectIdOf("203.0.113.7:4242"))
    }

    @Test
    fun expect_id_null_for_broken_link() {
        // Та же битая ссылка, что в broken_link_yields_no_endpoint — id
        // не должен отдаться отдельно от эндпоинта.
        assertNull(nodeExpectIdOf("min://node?h=203.0.113.7"))
    }

    // ── w вместе с endpoint (nodeWrapperOf) ───────────────────────────────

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

    /** §3.8.2 п.2: only the key inside `w` confirms the node; `id` and `k` alone do not. */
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
}
