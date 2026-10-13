// SPDX-License-Identifier: Apache-2.0
package org.min.android.group

import org.min.android.store.GroupRole

/**
 * GROUP-ROLES S7: the pure UI side of the permissions matrix.
 * It decides ONLY which affordances to show — the authoritative check
 * stays in Rust: the role is read from the group state (the MLS role registry), and
 * the node checks the action against it (fail-closed). Therefore
 * a slight over-permissiveness here is safe: a forbidden action is
 * silently rejected by Rust (no event), and the UI simply must not offer
 * something pointless.
 *
 * Hierarchy (SimpleX rule): an action on a member applies only to a role ≤ the role
 * of the actor; the Owner is not demotable; an Admin operates only on Members for promote /
 * demote, but may kick both a Member and an Admin (target ≤ Admin).
 */
object GroupPerms {

    /**
     * The roles to which [self] may move [target] (empty ⇒ do not show
     * the role-change menu). The target's current role is excluded from the list.
     * - Owner: Admin / Member. `GROUP-OWNERSHIP-CONTINUITY` U-CO4: not Owner —
     *   `GroupRole` does not distinguish the cryptographic owner from a co-owner
     *   (both read as `GroupRole.Owner`), and only the first may give away Owner; without such a
     *   signal at the FFI boundary the UI fails closed, not offering an action that
     *   Rust would reject anyway
     *   (`OwnerGrantRequiresBindingOwner`/`CoOwnerCapReached`).
     * - Admin: only Member → Admin (target < Admin, not up to Owner).
     * - Member: nothing.
     */
    fun allowedRoleTargets(self: GroupRole, target: GroupRole): List<GroupRole> = when (self) {
        GroupRole.Owner ->
            listOf(GroupRole.Admin, GroupRole.Member).filter { it != target }
        GroupRole.Admin ->
            if (target == GroupRole.Member) listOf(GroupRole.Admin) else emptyList()
        GroupRole.Member -> emptyList()
    }

    /**
     * May [self] kick [target]. Owner — anyone except Owner; Admin —
     * anyone except Owner (target ≤ Admin); Member — nobody. A self-kick is cut off by
     * the calling UI (target ≠ its own dest).
     */
    fun canKick(self: GroupRole, target: GroupRole): Boolean = when (self) {
        GroupRole.Owner -> target != GroupRole.Owner
        GroupRole.Admin -> target != GroupRole.Owner
        GroupRole.Member -> false
    }

    /**
     * May [self] invite into a group with the given [open] policy.
     * Owner and Admin — always: the role is taken from the registry in the group state,
     * identical for all members. Member — only in an open group
     * (closed ⇒ ✗).
     */
    fun canInvite(self: GroupRole, open: Boolean): Boolean = when (self) {
        GroupRole.Owner -> true
        GroupRole.Admin -> true
        GroupRole.Member -> open
    }
}
