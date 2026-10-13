// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeGroupPrefs : ContactPrefs {
    val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

private const val G1 = "aa11bb22cc33dd44ee55ff6677889900"
private const val G2 = "0011223344556677aabbccddeeff0001"
private const val H1 = "1111111111111111aaaaaaaaaaaaaaaa"
private const val H2 = "2222222222222222bbbbbbbbbbbbbbbb"

class GroupStoreTest {

    @Test
    fun unset_name_is_null() {
        val s = GroupStore(FakeGroupPrefs())
        assertNull(s.nameFor(G1))
    }

    @Test
    fun set_then_get_name_roundtrip() {
        val s = GroupStore(FakeGroupPrefs())
        s.setName(G1, "Семья")
        assertEquals("Семья", s.nameFor(G1))
    }

    @Test
    fun name_is_trimmed() {
        val s = GroupStore(FakeGroupPrefs())
        s.setName(G1, "  Work  ")
        assertEquals("Work", s.nameFor(G1))
    }

    @Test
    fun blank_or_null_clears_name() {
        val s = GroupStore(FakeGroupPrefs())
        s.setName(G1, "X")
        s.setName(G1, "   ")
        assertNull(s.nameFor(G1))
        s.setName(G1, "Y")
        s.setName(G1, null)
        assertNull(s.nameFor(G1))
    }

    @Test
    fun group_id_normalized_to_lowercase() {
        val s = GroupStore(FakeGroupPrefs())
        s.setName(G1.uppercase(), "Test")
        assertEquals("Test", s.nameFor(G1))
        assertEquals("Test", s.nameFor(G1.uppercase()))
    }

    @Test
    fun default_role_is_member() {
        val s = GroupStore(FakeGroupPrefs())
        assertEquals(GroupRole.Member, s.roleFor(G1))
    }

    @Test
    fun set_role_roundtrip() {
        val s = GroupStore(FakeGroupPrefs())
        s.setRole(G1, GroupRole.Owner)
        assertEquals(GroupRole.Owner, s.roleFor(G1))
        s.setRole(G1, GroupRole.Admin)
        assertEquals(GroupRole.Admin, s.roleFor(G1))
    }

    @Test
    fun known_members_empty_by_default() {
        val s = GroupStore(FakeGroupPrefs())
        assertTrue(s.knownMembers(G1).isEmpty())
    }

    @Test
    fun add_known_member_dedups_and_keeps_order() {
        val s = GroupStore(FakeGroupPrefs())
        s.addKnownMember(G1, H1)
        s.addKnownMember(G1, H2)
        s.addKnownMember(G1, H1) // dup
        assertEquals(listOf(H1, H2), s.knownMembers(G1))
    }

    @Test
    fun add_known_member_normalizes_hex() {
        val s = GroupStore(FakeGroupPrefs())
        s.addKnownMember(G1, H1.uppercase())
        assertEquals(listOf(H1), s.knownMembers(G1))
    }

    @Test
    fun remove_known_member() {
        val s = GroupStore(FakeGroupPrefs())
        s.addKnownMember(G1, H1)
        s.addKnownMember(G1, H2)
        s.removeKnownMember(G1, H1)
        assertEquals(listOf(H2), s.knownMembers(G1))
        s.removeKnownMember(G1, H2)
        assertTrue(s.knownMembers(G1).isEmpty())
    }

    @Test
    fun index_tracks_groups_via_setname() {
        val s = GroupStore(FakeGroupPrefs())
        s.setName(G1, "A")
        s.setName(G2, "B")
        assertEquals(setOf(G1, G2), s.allGroupIds().toSet())
    }

    @Test
    fun index_tracks_groups_via_setrole() {
        val s = GroupStore(FakeGroupPrefs())
        s.setRole(G1, GroupRole.Owner)
        assertEquals(listOf(G1), s.allGroupIds())
    }

    @Test
    fun index_tracks_groups_via_add_known_member() {
        val s = GroupStore(FakeGroupPrefs())
        s.addKnownMember(G1, H1)
        assertEquals(listOf(G1), s.allGroupIds())
    }

    @Test
    fun forget_wipes_all_keys_and_index() {
        val s = GroupStore(FakeGroupPrefs())
        s.setName(G1, "X")
        s.setRole(G1, GroupRole.Owner)
        s.addKnownMember(G1, H1)
        s.forget(G1)
        assertNull(s.nameFor(G1))
        assertEquals(GroupRole.Member, s.roleFor(G1))
        assertTrue(s.knownMembers(G1).isEmpty())
        assertTrue(s.allGroupIds().isEmpty())
    }

    @Test
    fun persists_across_new_store_same_prefs() {
        val prefs = FakeGroupPrefs()
        GroupStore(prefs).setName(G1, "Persist")
        GroupStore(prefs).addKnownMember(G1, H1)
        val rehydrated = GroupStore(prefs)
        assertEquals("Persist", rehydrated.nameFor(G1))
        assertEquals(listOf(H1), rehydrated.knownMembers(G1))
        assertEquals(listOf(G1), rehydrated.allGroupIds())
    }

    // ===== UX-bug-2: pendingCreateNames persistence =====

    @Test
    fun pending_names_empty_by_default() {
        val s = GroupStore(FakeGroupPrefs())
        assertTrue(s.loadPendingCreateNames().isEmpty())
    }

    @Test
    fun add_pending_name_roundtrips_via_prefs() {
        val prefs = FakeGroupPrefs()
        GroupStore(prefs).addPendingCreateName("Семья", 1_000L)
        GroupStore(prefs).addPendingCreateName("Work", 2_000L)
        val rehydrated = GroupStore(prefs).loadPendingCreateNames()
        assertEquals(
            listOf(
                PendingCreateName("Семья", 1_000L),
                PendingCreateName("Work", 2_000L),
            ),
            rehydrated,
        )
    }

    @Test
    fun add_pending_name_trims_blank_dropped() {
        val s = GroupStore(FakeGroupPrefs())
        s.addPendingCreateName("   ", 10L)
        assertTrue(s.loadPendingCreateNames().isEmpty())
        s.addPendingCreateName("  X  ", 11L)
        assertEquals(listOf(PendingCreateName("X", 11L)), s.loadPendingCreateNames())
    }

    @Test
    fun replace_pending_names_overwrites_fully() {
        val s = GroupStore(FakeGroupPrefs())
        s.addPendingCreateName("A", 1L)
        s.addPendingCreateName("B", 2L)
        s.replacePendingCreateNames(listOf(PendingCreateName("C", 3L)))
        assertEquals(listOf(PendingCreateName("C", 3L)), s.loadPendingCreateNames())
    }

    @Test
    fun replace_pending_names_empty_clears_key() {
        val s = GroupStore(FakeGroupPrefs())
        s.addPendingCreateName("A", 1L)
        s.replacePendingCreateNames(emptyList())
        assertTrue(s.loadPendingCreateNames().isEmpty())
    }

    @Test
    fun prune_pending_names_drops_expired_only() {
        val s = GroupStore(FakeGroupPrefs())
        s.addPendingCreateName("old", 1_000L)
        s.addPendingCreateName("fresh", 6_000L)
        val survivors = s.prunePendingCreateNames(nowMs = 7_000L, maxAgeMs = 5_000L)
        assertEquals(listOf(PendingCreateName("fresh", 6_000L)), survivors)
        // Persisted state matches return value.
        assertEquals(survivors, s.loadPendingCreateNames())
    }

    @Test
    fun prune_pending_names_idempotent_when_all_fresh() {
        val s = GroupStore(FakeGroupPrefs())
        s.addPendingCreateName("a", 1_000L)
        s.addPendingCreateName("b", 2_000L)
        val before = s.loadPendingCreateNames()
        val after = s.prunePendingCreateNames(nowMs = 2_500L, maxAgeMs = 10_000L)
        assertEquals(before, after)
    }

    @Test
    fun pending_names_survive_special_chars_csv_safe() {
        // Comma + colon + percent must roundtrip — they collide with the CSV
        // delimiter, the `<ts>:<name>` separator, and the escape marker.
        val prefs = FakeGroupPrefs()
        GroupStore(prefs).addPendingCreateName("a,b:c%d", 42L)
        val out = GroupStore(prefs).loadPendingCreateNames()
        assertEquals(listOf(PendingCreateName("a,b:c%d", 42L)), out)
    }

    @Test
    fun load_pending_names_skips_corrupted_entries() {
        // Manually plant a malformed entry; loader must tolerate and skip.
        val prefs = FakeGroupPrefs()
        prefs.putString("groups.pending_names.queue", "garbage,42:ok,not_a_ts:nope")
        val out = GroupStore(prefs).loadPendingCreateNames()
        assertEquals(listOf(PendingCreateName("ok", 42L)), out)
    }
}
