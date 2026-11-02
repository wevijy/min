// SPDX-License-Identifier: Apache-2.0
package org.min.android.group

import org.min.android.store.GroupRole
import org.min.android.store.GroupStore

/**
 * GROUP-FS F11-S4a: a pure reducer (side effects limited to [GroupStore] + queue mutation)
 * of MLS events into [GroupStore]. Extracted from `NodeViewModel.reduce` for
 * unit testability without the AndroidViewModel framework. No Compose or StateFlow.
 *
 * **Discriminator owner-vs-welcomed (advisor 2026-05-27):** `members.len()==1`
 * AND the only member is us → owner path; otherwise → welcomed (a Welcome put us into an
 * existing group). Source of truth: `min-node::events.rs:206-209` — the owner
 * after `create_group` emits `members=[me]` (no invitees).
 *
 * **Invariant:** `me` NEVER gets into `GroupStore.knownMembers` (there are only
 * others there). A hard-fail `require` catches the bugs once; a silent ignore would
 * hide them.
 */
object GroupReducer {

    /**
     * `NodeEvent::GroupCreated` reducer. Side-effects:
     * - **Owner path** (`others.isEmpty()`): pop the first name from [pendingNames]
     *   (if any) → `setName`; `setRole(Owner)`. If the queue is empty (race /
     *   restart), the name is not set — the UI shows `Group <prefix>`.
     * - **Welcomed path:** `setRole(Member)`; add `others` to
     *   knownMembers.
     *
     * F11-S2: `previousMembership` — the sticky F9 flag from Rust. Returns
     * `true` ⇔ the event is a rejoin (welcomed path && previousMembership=true).
     * The caller (ViewModel) on `true` writes the welcome-arrival timestamp into
     * `groupRejoinAt[gid]` for the banner divider. The owner path always
     * returns `false` (creating a fresh group is not a rejoin).
     */
    fun onGroupCreated(
        store: GroupStore,
        groupIdHex: String,
        memberHashesHex: List<String>,
        myDestHashHex: String,
        pendingNames: ArrayDeque<String>,
        previousMembership: Boolean,
    ): Boolean {
        val gid = groupIdHex.lowercase()
        val me = myDestHashHex.lowercase()
        val others = memberHashesHex
            .map { it.lowercase() }
            .filter { it != me }
        return if (others.isEmpty()) {
            pendingNames.removeFirstOrNull()?.let { store.setName(gid, it) }
            store.setRole(gid, GroupRole.Owner)
            false
        } else {
            store.setRole(gid, GroupRole.Member)
            others.forEach { store.addKnownMember(gid, it) }
            previousMembership
        }
    }

    /**
     * TASK-565: a `GroupCreated` of the owner path — the group this node just
     * created ([onGroupCreated] names it from the pending queue). A Welcome
     * always lists other members.
     */
    fun createdByMe(memberHashesHex: List<String>, myDestHashHex: String): Boolean =
        memberHashesHex.all { it.equals(myDestHashHex, ignoreCase = true) }

    /**
     * `NodeEvent::GroupMemberAdded` reducer (owner-side emit after a successful
     * `add_member` + fan-out, or receiver-side via `GroupCommitApplied`).
     * Self-filter is enforced: hard-fail (see the invariant in the doc comment).
     */
    fun onGroupMemberAdded(
        store: GroupStore,
        groupIdHex: String,
        memberDestHashHex: String,
        myDestHashHex: String,
    ) {
        val gid = groupIdHex.lowercase()
        val member = memberDestHashHex.lowercase()
        require(member != myDestHashHex.lowercase()) {
            "GroupMemberAdded must not include self (group=$gid)"
        }
        store.addKnownMember(gid, member)
    }

    /**
     * `NodeEvent::GroupMemberInviteFailed` (the pending invite TTL=1h expired).
     * Side effect: it does NOT touch the store — the failed invitee has not yet been in
     * knownMembers
     * (kp_resp did not arrive). Returns `member_source_hash`, so the caller
     * adds it to `state.groupMemberInviteFailed` (UI per-friend chip).
     */
    fun onGroupMemberInviteFailed(
        groupIdHex: String,
        memberSourceHashHex: String,
    ): Pair<String, String> = groupIdHex.lowercase() to memberSourceHashHex.lowercase()

    /**
     * `NodeEvent::GroupMemberRemoved` (F8 S1) — owner-side emit after
     * `remove_member` + Commit fan-out. Third-party members (welcomed) get
     * this via `GroupCommitApplied` (epoch advanced) and a diff — but in F8 S1
     * a receiver-side event is NOT emitted: the current reducer handles only the
     * owner self-emit. Side effect: `removeKnownMember(member)`.
     * Hard-fail self-protection: self cannot be in knownMembers, and the UI gate
     * must not let one remove oneself through this arc (for self → LeaveGroup).
     */
    fun onGroupMemberRemoved(
        store: GroupStore,
        groupIdHex: String,
        memberDestHashHex: String,
        myDestHashHex: String,
    ) {
        val gid = groupIdHex.lowercase()
        val member = memberDestHashHex.lowercase()
        require(member != myDestHashHex.lowercase()) {
            "GroupMemberRemoved must not target self (group=$gid)"
        }
        store.removeKnownMember(gid, member)
    }

    /**
     * `NodeEvent::GroupLeft` (F8 S2) — self leaving. Side-effect:
     * `store.forget(gid)`. Further cleanup (state.groups / groupMessages) is
     * up to the caller (it also triggers nav-back).
     */
    fun onGroupLeft(store: GroupStore, groupIdHex: String) {
        store.forget(groupIdHex.lowercase())
    }
}
