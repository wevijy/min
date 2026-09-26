// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * In-memory [ContactPrefs] для plain-JVM теста (в app — SharedPreferences).
 * Счётчики записей нужны `ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN`: там чинится
 * не значение, а ЧИСЛО обращений (каждое = GCM-seal + коммит prefs).
 */
private class FakePrefs : ContactPrefs {
    val map = HashMap<String, String>()
    val puts = mutableListOf<String>()
    val removes = mutableListOf<String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        puts += key
        map[key] = value
    }
    override fun remove(key: String) {
        removes += key
        map.remove(key)
    }
}

/**
 * UX-B: персистентная адресная книга (alias по dest-hash). Имя контакта —
 * device-local UI-метка, переживает рестарт. Чистая логика (plain JVM).
 */
class ContactStoreTest {

    @Test
    fun unset_name_is_null() {
        val s = ContactStore(FakePrefs())
        assertNull(s.nameFor("0123456789abcdef0123456789abcdef"))
    }

    @Test
    fun set_then_get_roundtrip() {
        val s = ContactStore(FakePrefs())
        s.setName("aabbccddeeff00112233445566778899", "Alice")
        assertEquals("Alice", s.nameFor("aabbccddeeff00112233445566778899"))
    }

    @Test
    fun name_is_trimmed() {
        val s = ContactStore(FakePrefs())
        s.setName("hash1", "  Bob  ")
        assertEquals("Bob", s.nameFor("hash1"))
    }

    @Test
    fun blank_or_null_clears_entry() {
        val s = ContactStore(FakePrefs())
        s.setName("hash1", "Carol")
        s.setName("hash1", "   ")
        assertNull(s.nameFor("hash1")) // blank → запись удалена
        s.setName("hash1", "Dave")
        s.setName("hash1", null)
        assertNull(s.nameFor("hash1")) // null → запись удалена
    }

    @Test
    fun persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setName("h", "Eve")
        // Новый инстанс над теми же prefs — имитация рестарта приложения.
        assertEquals("Eve", ContactStore(prefs).nameFor("h")) // переживает «рестарт»
    }

    @Test
    fun overwrite_updates_name() {
        val s = ContactStore(FakePrefs())
        s.setName("h", "Frank")
        s.setName("h", "Franklin")
        assertEquals("Franklin", s.nameFor("h"))
    }

    // --- MSGR-VERIFY slice 2a: verified-флаг (per-dest-hash) ---

    @Test
    fun unverified_by_default() {
        assertFalse(ContactStore(FakePrefs()).isVerified("h"))
    }

    @Test
    fun set_verified_then_true_then_clear() {
        val s = ContactStore(FakePrefs())
        s.setVerified("h", true)
        assertTrue(s.isVerified("h"))
        s.setVerified("h", false)
        assertFalse(s.isVerified("h"))
    }

    @Test
    fun verified_is_per_dest_hash_isolated() {
        val s = ContactStore(FakePrefs())
        s.setVerified("hashA", true)
        assertTrue(s.isVerified("hashA"))
        assertFalse(s.isVerified("hashB")) // ротация identity = новый hash = заново false
    }

    @Test
    fun verified_independent_of_name_lifecycle() {
        val s = ContactStore(FakePrefs())
        s.setVerified("h", true)
        s.setName("h", "Grace")
        s.setName("h", null) // удаление UI-метки
        assertTrue(s.isVerified("h")) // крипто-факт (dest-hash↔pubkey) не изменился
        assertNull(s.nameFor("h"))
    }

    @Test
    fun verified_persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setVerified("h", true)
        assertTrue(ContactStore(prefs).isVerified("h")) // переживает «рестарт»
    }

    // --- MSGR-BLOCK (mute-only): per-dest-hash mute-флаг ---

    @Test
    fun unmuted_by_default() {
        assertFalse(ContactStore(FakePrefs()).isMuted("h"))
    }

    @Test
    fun set_muted_then_true_then_clear() {
        val s = ContactStore(FakePrefs())
        s.setMuted("h", true)
        assertTrue(s.isMuted("h"))
        s.setMuted("h", false)
        assertFalse(s.isMuted("h"))
    }

    @Test
    fun muted_is_per_dest_hash_isolated() {
        val s = ContactStore(FakePrefs())
        s.setMuted("hashA", true)
        assertTrue(s.isMuted("hashA"))
        assertFalse(s.isMuted("hashB"))
    }

    @Test
    fun muted_independent_of_name_lifecycle() {
        val s = ContactStore(FakePrefs())
        s.setMuted("h", true)
        s.setName("h", "Grace")
        s.setName("h", null)
        assertTrue(s.isMuted("h"))
        assertNull(s.nameFor("h"))
    }

    @Test
    fun muted_persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setMuted("h", true)
        assertTrue(ContactStore(prefs).isMuted("h")) // переживает «рестарт»
    }

    // --- MSGR-EPHEMERAL E1b-UI: per-chat TTL «исчезающих» (per-dest-hash) ---

    @Test
    fun ttl_off_by_default() {
        assertNull(ContactStore(FakePrefs()).ttlSeconds("h"))
    }

    @Test
    fun set_ttl_then_get_then_clear() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("h", 3600)
        assertEquals(3600, s.ttlSeconds("h"))
        s.setTtlSeconds("h", null) // null → выключить (удалить ключ)
        assertNull(s.ttlSeconds("h"))
    }

    @Test
    fun ttl_non_positive_clears_entry() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("h", 86400)
        s.setTtlSeconds("h", 0) // ≤0 трактуем как «выкл» (defensive)
        assertNull(s.ttlSeconds("h"))
        s.setTtlSeconds("h", 86400)
        s.setTtlSeconds("h", -1)
        assertNull(s.ttlSeconds("h"))
    }

    @Test
    fun ttl_corrupt_stored_value_is_null() {
        val prefs = FakePrefs()
        prefs.putString("contact.h.ttl_s", "not-a-number") // битое значение at-rest
        assertNull(ContactStore(prefs).ttlSeconds("h")) // guard, без исключения
    }

    @Test
    fun ttl_is_per_dest_hash_isolated() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("hashA", 3600)
        assertEquals(3600, s.ttlSeconds("hashA"))
        assertNull(s.ttlSeconds("hashB")) // ротация identity = новый hash = заново выкл
    }

    @Test
    fun ttl_independent_of_name_lifecycle() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("h", 3600)
        s.setName("h", "Heidi")
        s.setName("h", null) // удаление UI-метки не трогает ttl-ключ
        assertEquals(3600, s.ttlSeconds("h"))
        assertNull(s.nameFor("h"))
    }

    @Test
    fun ttl_persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setTtlSeconds("h", 86400)
        assertEquals(86400, ContactStore(prefs).ttlSeconds("h")) // переживает «рестарт»
    }

    // --- UX-D-slice3: forget() — атомарный снос всех device-local меток ---

    @Test
    fun forget_clears_all_per_hash_keys() {
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        s.setName("h", "Ivan")
        s.setCachedName("h", "ivan-announce")
        s.setVerified("h", true)
        s.setTtlSeconds("h", 3600)
        s.setMuted("h", true)
        s.setBlocked("h", true)
        s.setPeerNoScreenshot("h", true)
        s.setCachedStatus("h", "на связи")
        s.setUnverifiedAck("h", true)

        s.forget("h")

        assertNull(s.nameFor("h"))
        assertNull(s.cachedName("h"))
        assertFalse(s.isVerified("h"))
        assertNull(s.ttlSeconds("h"))
        assertFalse(s.isMuted("h"))
        assertFalse(s.isBlocked("h"))
        assertFalse(s.peerNoScreenshot("h"))
        assertNull(s.cachedStatus("h"))
        assertFalse(s.unverifiedAck("h"))
        assertTrue(prefs.map.isEmpty()) // ни одного остаточного ключа
    }

    @Test
    fun unverified_ack_round_trip() {
        val s = ContactStore(FakePrefs())
        assertFalse(s.unverifiedAck("h")) // default
        s.setUnverifiedAck("h", true)
        assertTrue(s.unverifiedAck("h"))
        s.setUnverifiedAck("h", false)
        assertFalse(s.unverifiedAck("h"))
    }

    @Test
    fun cached_status_round_trip_and_blank_clears() {
        val s = ContactStore(FakePrefs())
        assertNull(s.cachedStatus("h")) // default
        s.setCachedStatus("h", "  online  ")
        assertEquals("online", s.cachedStatus("h")) // trimmed
        s.setCachedStatus("h", "   ")
        assertNull(s.cachedStatus("h")) // blank → удалён
    }

    @Test
    fun forget_is_per_dest_hash_isolated() {
        val s = ContactStore(FakePrefs())
        s.setName("hashA", "Alice")
        s.setName("hashB", "Bob")
        s.forget("hashA")
        assertNull(s.nameFor("hashA"))
        assertEquals("Bob", s.nameFor("hashB")) // другой контакт не задет
    }

    @Test
    fun forget_is_idempotent_on_unknown_hash() {
        val s = ContactStore(FakePrefs())
        s.forget("never-seen") // не должно бросать
        assertNull(s.nameFor("never-seen"))
    }

    // ── ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN ───────────────────────────

    @Test
    fun repeated_announce_with_the_same_name_writes_once() {
        // Темп задаёт сеть: announce от одного пира приходит снова и снова, а
        // имя в нём то же. Раньше это давало запечатанную запись на каждый.
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        repeat(10) { s.setCachedName("h", "Alice") }
        assertEquals("десять одинаковых announce — одна запись", 1, prefs.puts.size)
        assertEquals("Alice", s.cachedName("h"))

        // Смена значения писаться обязана.
        s.setCachedName("h", "Alice-2")
        assertEquals(2, prefs.puts.size)
        assertEquals("Alice-2", s.cachedName("h"))
    }

    @Test
    fun repeated_announce_with_the_same_status_writes_once() {
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        repeat(10) { s.setCachedStatus("h", "on the road") }
        assertEquals(1, prefs.puts.size)
        assertEquals("on the road", s.cachedStatus("h"))
    }

    @Test
    fun blank_status_on_an_empty_slot_does_not_touch_prefs() {
        // Legacy-announce без статуса приходит с пустой строкой; снимать
        // нечего, а каждое `remove` — это коммит prefs.
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        repeat(5) { s.setCachedStatus("h", "") }
        repeat(5) { s.setCachedName("h", null) }
        assertEquals(0, prefs.puts.size)
        assertEquals("снимать было нечего — ни одного remove", 0, prefs.removes.size)
    }

    @Test
    fun clearing_an_existing_value_still_removes_exactly_once() {
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        s.setCachedName("h", "Alice")
        prefs.puts.clear()
        repeat(4) { s.setCachedName("h", "  ") }
        assertEquals("первое снятие сработало, остальные — no-op", 1, prefs.removes.size)
        assertNull(s.cachedName("h"))
        assertEquals(0, prefs.puts.size)
    }
}
