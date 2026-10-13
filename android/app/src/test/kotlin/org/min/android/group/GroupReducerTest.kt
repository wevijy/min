// SPDX-License-Identifier: Apache-2.0
package org.min.android.group

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.min.android.store.ContactPrefs
import org.min.android.store.GroupRole
import org.min.android.store.GroupStore

private class FakeRedPrefs : ContactPrefs {
    val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

private const val GID = "aa11bb22cc33dd44ee55ff6677889900"
private const val ME = "1111111111111111aaaaaaaaaaaaaaaa"
private const val ALICE = "2222222222222222bbbbbbbbbbbbbbbb"
private const val BOB = "3333333333333333cccccccccccccccc"

class GroupReducerTest {

    @Test
    fun on_created_owner_path_consumes_pending_name_and_sets_owner_role() {
        val store = GroupStore(FakeRedPrefs())
        val pending = ArrayDeque(listOf("Семья", "Work"))
        val isRejoin = GroupReducer.onGroupCreated(
            store, GID, listOf(ME), ME, pending, previousMembership = false,
        )
        assertEquals(false, isRejoin)
        assertEquals("Семья", store.nameFor(GID))
        assertEquals(GroupRole.Owner, store.roleFor(GID))
        assertEquals(0, store.knownMembers(GID).size)
        assertEquals(listOf("Work"), pending.toList())
    }

    @Test
    fun on_created_owner_path_with_empty_queue_sets_role_no_name() {
        val store = GroupStore(FakeRedPrefs())
        val pending = ArrayDeque<String>()
        GroupReducer.onGroupCreated(
            store, GID, listOf(ME), ME, pending, previousMembership = false,
        )
        assertNull(store.nameFor(GID))
        assertEquals(GroupRole.Owner, store.roleFor(GID))
    }

    @Test
    fun on_created_welcomed_path_sets_member_role_and_adds_others() {
        val store = GroupStore(FakeRedPrefs())
        val pending = ArrayDeque(listOf("Я не должен попасть"))
        val isRejoin = GroupReducer.onGroupCreated(
            store, GID, listOf(ME, ALICE, BOB), ME, pending, previousMembership = false,
        )
        // The Welcomed path does not touch pendingNames (we are not the initiator).
        assertEquals(listOf("Я не должен попасть"), pending.toList())
        assertEquals(GroupRole.Member, store.roleFor(GID))
        assertEquals(setOf(ALICE, BOB), store.knownMembers(GID).toSet())
        assertNull(store.nameFor(GID))
        assertEquals(false, isRejoin)
    }

    @Test
    fun on_created_welcomed_filters_self_from_others_list() {
        val store = GroupStore(FakeRedPrefs())
        // Case: members explicitly include us second (MLS ordering is not guaranteed).
        GroupReducer.onGroupCreated(
            store, GID, listOf(ALICE, ME, BOB), ME, ArrayDeque(),
            previousMembership = false,
        )
        assertEquals(setOf(ALICE, BOB), store.knownMembers(GID).toSet())
    }

    @Test
    fun on_created_normalizes_hex_case() {
        val store = GroupStore(FakeRedPrefs())
        GroupReducer.onGroupCreated(
            store,
            GID.uppercase(),
            listOf(ME.uppercase(), ALICE.uppercase()),
            ME.uppercase(),
            ArrayDeque(),
            previousMembership = false,
        )
        assertEquals(GroupRole.Member, store.roleFor(GID))
        assertEquals(listOf(ALICE), store.knownMembers(GID))
    }

    // ===== F11-S2 rejoin/fresh tests =====

    @Test
    fun on_created_owner_path_returns_false_even_if_prev_true() {
        // F11-S2 invariant: owner-create_group always emits prev=false from Rust;
        // if this ever breaks, the owner path STILL does not rejoin.
        val store = GroupStore(FakeRedPrefs())
        val isRejoin = GroupReducer.onGroupCreated(
            store, GID, listOf(ME), ME, ArrayDeque(), previousMembership = true,
        )
        assertEquals(false, isRejoin)
        assertEquals(GroupRole.Owner, store.roleFor(GID))
    }

    @Test
    fun on_created_welcomed_with_prev_true_returns_true_rejoin() {
        val store = GroupStore(FakeRedPrefs())
        val isRejoin = GroupReducer.onGroupCreated(
            store, GID, listOf(ME, ALICE), ME, ArrayDeque(),
            previousMembership = true,
        )
        assertEquals(true, isRejoin)
        assertEquals(GroupRole.Member, store.roleFor(GID))
        assertEquals(listOf(ALICE), store.knownMembers(GID))
    }

    @Test
    fun on_created_welcomed_with_prev_false_returns_false_fresh() {
        val store = GroupStore(FakeRedPrefs())
        val isRejoin = GroupReducer.onGroupCreated(
            store, GID, listOf(ME, ALICE), ME, ArrayDeque(),
            previousMembership = false,
        )
        assertEquals(false, isRejoin)
        assertEquals(GroupRole.Member, store.roleFor(GID))
    }

    @Test
    fun on_member_added_appends_known_member() {
        val store = GroupStore(FakeRedPrefs())
        store.setRole(GID, GroupRole.Owner)
        GroupReducer.onGroupMemberAdded(store, GID, ALICE, ME)
        GroupReducer.onGroupMemberAdded(store, GID, BOB, ME)
        assertEquals(listOf(ALICE, BOB), store.knownMembers(GID))
    }

    @Test
    fun on_member_added_dedups() {
        val store = GroupStore(FakeRedPrefs())
        GroupReducer.onGroupMemberAdded(store, GID, ALICE, ME)
        GroupReducer.onGroupMemberAdded(store, GID, ALICE, ME)
        assertEquals(listOf(ALICE), store.knownMembers(GID))
    }

    @Test
    fun on_member_added_rejects_self_hard() {
        val store = GroupStore(FakeRedPrefs())
        assertThrows(IllegalArgumentException::class.java) {
            GroupReducer.onGroupMemberAdded(store, GID, ME, ME)
        }
    }

    @Test
    fun on_invite_failed_returns_normalized_pair() {
        val pair = GroupReducer.onGroupMemberInviteFailed(GID.uppercase(), ALICE.uppercase())
        assertEquals(GID to ALICE, pair)
    }

    // ===== F8 S4 unit tests =====

    @Test
    fun on_member_removed_drops_from_known_members() {
        val store = GroupStore(FakeRedPrefs())
        GroupReducer.onGroupMemberAdded(store, GID, ALICE, ME)
        GroupReducer.onGroupMemberAdded(store, GID, BOB, ME)
        GroupReducer.onGroupMemberRemoved(store, GID, ALICE, ME)
        assertEquals(listOf(BOB), store.knownMembers(GID))
    }

    @Test
    fun on_member_removed_idempotent_for_unknown() {
        val store = GroupStore(FakeRedPrefs())
        GroupReducer.onGroupMemberRemoved(store, GID, ALICE, ME)
        assertEquals(emptyList<String>(), store.knownMembers(GID))
    }

    @Test
    fun on_member_removed_rejects_self_hard() {
        val store = GroupStore(FakeRedPrefs())
        assertThrows(IllegalArgumentException::class.java) {
            GroupReducer.onGroupMemberRemoved(store, GID, ME, ME)
        }
    }

    @Test
    fun on_left_forgets_group_state() {
        val store = GroupStore(FakeRedPrefs())
        store.setName(GID, "Family")
        store.setRole(GID, GroupRole.Member)
        GroupReducer.onGroupMemberAdded(store, GID, ALICE, ME)
        assertEquals("Family", store.nameFor(GID))
        GroupReducer.onGroupLeft(store, GID)
        assertNull(store.nameFor(GID))
        // `fromWire(null)` fallback = Member (see GroupRole.fromWire).
        assertEquals(GroupRole.Member, store.roleFor(GID))
        assertEquals(emptyList<String>(), store.knownMembers(GID))
    }
}
