// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.chatDeepLink
import org.min.android.ui.nfc.introAddedName

/**
 * In-memory [ContactPrefs] for the plain-JVM test (in the app: SharedPreferences).
 * The record counters are needed for `ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN`: what is fixed there
 * is not the value but the NUMBER of accesses (each one = GCM seal + prefs commit).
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
    override fun keys(): Set<String> = map.keys.toSet()
}

/**
 * UX-B: persistent address book (alias by dest-hash). The contact name is a
 * device-local UI label that survives a restart. Pure logic (plain JVM).
 */
class ContactStoreTest {

    /**
     * TASK-619 AC: a profile sent over the pair renames the contact and
     * sets its status; an older one arriving late changes nothing; a blank
     * name keeps the name there and a blank status clears it. The user's
     * alias stays above the profile's name.
     */
    @Test
    fun a_later_profile_renames_and_an_older_one_does_not() {
        val s = ContactStore(FakePrefs())
        assertTrue(s.keepProfile("h", "Миша", "в дороге", 2_000))
        assertEquals("Миша", s.displayName("h"))
        assertEquals("в дороге", s.cachedStatus("h"))

        assertFalse("an older profile", s.keepProfile("h", "Михаил", "", 1_000))
        assertFalse("the same profile again", s.keepProfile("h", "Михаил", "", 2_000))
        assertEquals("Миша", s.displayName("h"))

        assertTrue(s.keepProfile("h", "", "", 3_000))
        assertEquals("a blank name keeps the name", "Миша", s.displayName("h"))
        assertNull("a blank status clears it", s.cachedStatus("h"))

        s.setName("h", "Брат")
        assertTrue(s.keepProfile("h", "Михаил", "", 4_000))
        assertEquals("the alias stays above", "Брат", s.displayName("h"))
        assertEquals("Михаил", s.cachedName("h"))
    }

    /** TASK-619: an open request's name is not purged as a stranger's. */
    @Test
    fun a_requests_profile_name_survives_the_stranger_purge() {
        val s = ContactStore(FakePrefs())
        s.keepProfile("aa", "Миша", "", 1_000)
        s.keepProfile("bb", "Чужой", "", 1_000)
        s.purgeStrangerNames(keep = setOf("aa"))
        assertEquals("Миша", s.cachedName("aa"))
        assertNull("control: a stranger's name goes", s.cachedName("bb"))
    }

    /**
     * TASK-593: a name and status a stranger announced leave the disk; a
     * contact's stay, and so does the stranger's other state.
     */
    @Test
    fun stranger_names_are_purged_and_contacts_kept() {
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        val friend = "a1".repeat(12)
        val stranger = "b2".repeat(12)
        s.addContact(friend)
        s.setCachedName(friend, "Аня")
        s.setCachedStatus(friend, "в пути")
        s.setCachedName(stranger, "Pixel 7")
        s.setCachedStatus(stranger, "привет")
        s.setMuted(stranger, true)

        assertEquals("entries dropped", 2, s.purgeStrangerNames())

        assertNull(s.cachedName(stranger))
        assertNull(s.cachedStatus(stranger))
        assertEquals("Аня", s.cachedName(friend))
        assertEquals("в пути", s.cachedStatus(friend))
        assertTrue("the stranger's other state stays", s.isMuted(stranger))
        assertEquals("a second pass drops nothing", 0, s.purgeStrangerNames())
    }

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
        assertNull(s.nameFor("hash1")) // blank → record deleted
        s.setName("hash1", "Dave")
        s.setName("hash1", null)
        assertNull(s.nameFor("hash1")) // null → record deleted
    }

    @Test
    fun persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setName("h", "Eve")
        // A new instance over the same prefs — simulating an app restart.
        assertEquals("Eve", ContactStore(prefs).nameFor("h")) // survives the "restart"
    }

    @Test
    fun overwrite_updates_name() {
        val s = ContactStore(FakePrefs())
        s.setName("h", "Frank")
        s.setName("h", "Franklin")
        assertEquals("Franklin", s.nameFor("h"))
    }

    // --- MSGR-VERIFY slice 2a: verified flag (per-dest-hash) ---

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
        assertFalse(s.isVerified("hashB")) // identity rotation = new hash = false again
    }

    @Test
    fun verified_independent_of_name_lifecycle() {
        val s = ContactStore(FakePrefs())
        s.setVerified("h", true)
        s.setName("h", "Grace")
        s.setName("h", null) // removing the UI label
        assertTrue(s.isVerified("h")) // the crypto fact (dest-hash↔pubkey) did not change
        assertNull(s.nameFor("h"))
    }

    @Test
    fun verified_persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setVerified("h", true)
        assertTrue(ContactStore(prefs).isVerified("h")) // survives "restart"
    }

    // --- MSGR-BLOCK (mute-only): per-dest-hash mute flag ---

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
        assertTrue(ContactStore(prefs).isMuted("h")) // survives "restart"
    }

    // --- MSGR-EPHEMERAL E1b-UI: per-chat TTL of "disappearing" messages (per-dest-hash) ---

    @Test
    fun ttl_off_by_default() {
        assertNull(ContactStore(FakePrefs()).ttlSeconds("h"))
    }

    @Test
    fun set_ttl_then_get_then_clear() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("h", 3600)
        assertEquals(3600, s.ttlSeconds("h"))
        s.setTtlSeconds("h", null) // null → off (delete the key)
        assertNull(s.ttlSeconds("h"))
    }

    @Test
    fun ttl_non_positive_clears_entry() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("h", 86400)
        s.setTtlSeconds("h", 0) // ≤0 is treated as "off" (defensive)
        assertNull(s.ttlSeconds("h"))
        s.setTtlSeconds("h", 86400)
        s.setTtlSeconds("h", -1)
        assertNull(s.ttlSeconds("h"))
    }

    @Test
    fun ttl_corrupt_stored_value_is_null() {
        val prefs = FakePrefs()
        prefs.putString("contact.h.ttl_s", "not-a-number") // corrupted at-rest value
        assertNull(ContactStore(prefs).ttlSeconds("h")) // guard, no exception
    }

    @Test
    fun ttl_is_per_dest_hash_isolated() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("hashA", 3600)
        assertEquals(3600, s.ttlSeconds("hashA"))
        assertNull(s.ttlSeconds("hashB")) // identity rotation = new hash = off again
    }

    @Test
    fun ttl_independent_of_name_lifecycle() {
        val s = ContactStore(FakePrefs())
        s.setTtlSeconds("h", 3600)
        s.setName("h", "Heidi")
        s.setName("h", null) // removing the UI label does not touch the ttl key
        assertEquals(3600, s.ttlSeconds("h"))
        assertNull(s.nameFor("h"))
    }

    @Test
    fun ttl_persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setTtlSeconds("h", 86400)
        assertEquals(86400, ContactStore(prefs).ttlSeconds("h")) // survives "restart"
    }

    // --- UX-D-slice3: forget() — atomic wipe of all device-local labels ---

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
        assertTrue(prefs.map.isEmpty()) // not a single leftover key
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
        assertNull(s.cachedStatus("h")) // blank → deleted
    }

    @Test
    fun forget_is_per_dest_hash_isolated() {
        val s = ContactStore(FakePrefs())
        s.setName("hashA", "Alice")
        s.setName("hashB", "Bob")
        s.forget("hashA")
        assertNull(s.nameFor("hashA"))
        assertEquals("Bob", s.nameFor("hashB")) // another contact is not touched
    }

    @Test
    fun forget_is_idempotent_on_unknown_hash() {
        val s = ContactStore(FakePrefs())
        s.forget("never-seen") // must not throw
        assertNull(s.nameFor("never-seen"))
    }

    // ── ANNOUNCE-DRIVEN-KEYSTORE-WRITE-ON-MAIN ───────────────────────────

    @Test
    fun repeated_announce_with_the_same_name_writes_once() {
        // The network sets the pace: the announce from one peer arrives again and again, and
        // the name in it is the same. Previously this produced a sealed record each time.
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        repeat(10) { s.setCachedName("h", "Alice") }
        assertEquals("ten identical announces — one record", 1, prefs.puts.size)
        assertEquals("Alice", s.cachedName("h"))

        // A change of value must be written.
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
        // A legacy announce without status arrives with an empty string; there is nothing to
        // remove, and each `remove` is a prefs commit.
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        repeat(5) { s.setCachedStatus("h", "") }
        repeat(5) { s.setCachedName("h", null) }
        assertEquals(0, prefs.puts.size)
        assertEquals("nothing to remove — not a single remove", 0, prefs.removes.size)
    }

    @Test
    fun clearing_an_existing_value_still_removes_exactly_once() {
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        s.setCachedName("h", "Alice")
        prefs.puts.clear()
        repeat(4) { s.setCachedName("h", "  ") }
        assertEquals("the first removal worked, the rest are no-ops", 1, prefs.removes.size)
        assertNull(s.cachedName("h"))
        assertEquals(0, prefs.puts.size)
    }

    /** TASK-266: a chat opened by an intent is named by the saved alias. */
    @Test
    fun a_deep_link_chat_takes_the_saved_alias() {
        val s = ContactStore(FakePrefs())
        val h = "0123456789abcdef0123456789abcdef0123456789abcdef"
        s.setName(h, "Mom")
        assertEquals(h to "Mom", chatDeepLink(h, s))
    }

    /**
     * TASK-266: an address with no alias shows its prefix, even when the
     * network named it (an announce or a card is the sender's own claim).
     */
    @Test
    fun a_deep_link_to_an_unnamed_address_shows_its_prefix() {
        val s = ContactStore(FakePrefs())
        val h = "fedcba9876543210fedcba9876543210fedcba9876543210"
        s.setCachedName(h, "Mom")
        assertEquals(h to "fedcba98", chatDeepLink(h, s))
    }

    /**
     * TASK-266 #2: a `min://intro` card for an existing contact writes the
     * announce shelf (`setCachedName`), never the alias the user gave.
     */
    @Test
    fun a_card_name_does_not_overwrite_the_alias() {
        val s = ContactStore(FakePrefs())
        val h = "0123456789abcdef0123456789abcdef0123456789abcdef"
        s.setName(h, "Mom")
        s.setCachedName(h, "Eve")
        assertEquals("Mom", s.nameFor(h))
        assertEquals("Eve", s.cachedName(h))
    }

    /** TASK-266 #2: the chat a card opens keeps the alias of a named contact. */
    @Test
    fun an_added_card_opens_the_chat_under_the_alias() {
        val s = ContactStore(FakePrefs())
        val h = "0123456789abcdef0123456789abcdef0123456789abcdef"
        s.setName(h, "Mom")
        assertEquals("Mom", introAddedName(h, "Eve", s))
    }

    /** TASK-266 #2: an address the user has not named takes the card's label. */
    @Test
    fun an_added_card_names_an_unnamed_address() {
        val s = ContactStore(FakePrefs())
        val h = "fedcba9876543210fedcba9876543210fedcba9876543210"
        assertEquals("Eve", introAddedName(h, "Eve", s))
    }

    // TASK-396: the contact list is durable. Before, a contact was only an
    // alias or a chat row in memory, and an imported card was gone after a
    // restart until the peer announced or wrote.

    @Test
    fun an_added_contact_survives_a_new_store_over_the_same_prefs() {
        val prefs = FakePrefs()
        val bob = "b0b0".repeat(8)
        ContactStore(prefs).addContact(bob)

        val reopened = ContactStore(prefs)
        assertEquals(setOf(bob), reopened.contacts())
        assertTrue(reopened.isContact(bob))
    }

    @Test
    fun adding_twice_writes_once() {
        val prefs = FakePrefs()
        val s = ContactStore(prefs)
        val bob = "b0b0".repeat(8)
        s.addContact(bob)
        s.addContact(bob)
        assertEquals(1, prefs.puts.size)
    }

    @Test
    fun an_alias_makes_a_contact() {
        val s = ContactStore(FakePrefs())
        val bob = "b0b0".repeat(8)
        s.setName(bob, "Bob")
        assertEquals(setOf(bob), s.contacts())
    }

    @Test
    fun an_aliased_peer_from_before_the_list_is_adopted() {
        val prefs = FakePrefs()
        val bob = "b0b0".repeat(8)
        val eve = "e0e0".repeat(8)
        // An alias written before the list existed: no list entry.
        prefs.map["contact.$bob"] = "Bob"
        val s = ContactStore(prefs)
        assertTrue("an alias reads as a contact", s.isContact(bob))

        s.adoptAliased(listOf(bob, eve))

        assertEquals(setOf(bob), s.contacts())
    }

    @Test
    fun forget_takes_the_contact_off_the_list() {
        val s = ContactStore(FakePrefs())
        val bob = "b0b0".repeat(8)
        val eve = "e0e0".repeat(8)
        s.addContact(bob)
        s.addContact(eve)
        s.forget(bob)
        assertEquals(setOf(eve), s.contacts())
        assertFalse(s.isContact(bob))
    }

    /**
     * TASK-568: the book goes into a backup and comes back whole — the list,
     * the alias, "verified", blocked — on a phone that kept nothing; a book
     * restored over another account loses that account's records; a cut
     * snapshot changes nothing.
     */
    @Test
    fun the_book_goes_round_a_snapshot_and_replaces_what_was_there() {
        val anna = "a1".repeat(16)
        val bob = "b2".repeat(16)
        val from = FakePrefs()
        ContactStore(from).apply {
            setName(anna, "Аня")
            setVerified(anna, true)
            setName(bob, "Боб")
            setBlocked(bob, true)
        }
        from.map["wifi_on"] = "true"
        val snapshot = ContactStore(from).snapshot()

        val fresh = FakePrefs()
        fresh.map["contacts.list"] = "c3".repeat(16)
        fresh.map["contact.${"c3".repeat(16)}"] = "Старый"
        fresh.map["wifi_on"] = "false"
        val book = ContactStore(fresh)
        assertTrue((book.restoreSnapshot(snapshot) ?: 0) > 0)
        assertEquals("Аня", book.nameFor(anna))
        assertTrue("verified", book.isVerified(anna))
        assertTrue("blocked", book.isBlocked(bob))
        assertEquals(ContactStore(from).contacts(), book.contacts())
        assertTrue(anna in book.contacts())
        assertNull("the account restored over", fresh.map["contact.${"c3".repeat(16)}"])
        assertEquals("a phone setting is not the book's", "false", fresh.map["wifi_on"])

        val cut = snapshot.copyOf(snapshot.size - 3)
        val other = FakePrefs()
        other.map["contacts.list"] = anna
        assertEquals("a cut snapshot is not applied", null, ContactStore(other).restoreSnapshot(cut))
        assertEquals(anna, other.map["contacts.list"])
    }

    /**
     * TASK-683: a snapshot of version 2 is a newer Min's. It is refused by
     * name, not read as an empty book (it used to return the same 0), and
     * the book stays as it was. The control: the same snapshot at version 1
     * still reads.
     */
    @Test
    fun a_newer_contact_book_snapshot_is_refused_untouched() {
        val anna = "a1".repeat(16)
        val from = FakePrefs()
        ContactStore(from).setName(anna, "Аня")
        val v1 = ContactStore(from).snapshot()
        assertEquals("the snapshot's version byte", 1, v1[0].toInt())
        val v2 = v1.copyOf().also { it[0] = 2 }

        val held = FakePrefs()
        held.map["contacts.list"] = "c3".repeat(16)
        held.map["contact.${"c3".repeat(16)}"] = "Старый"
        val before = HashMap(held.map)
        val refused = runCatching { ContactStore(held).restoreSnapshot(v2) }.exceptionOrNull()
        assertTrue("$refused", refused is NewerContactSnapshotException)
        assertEquals(2, (refused as NewerContactSnapshotException).version)
        assertEquals("the book is untouched", before, held.map)

        assertTrue("control: version 1 reads", (ContactStore(held).restoreSnapshot(v1) ?: 0) > 0)
        assertEquals("Аня", ContactStore(held).nameFor(anna))
    }
}
