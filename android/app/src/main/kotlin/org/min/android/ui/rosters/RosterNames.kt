// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import uniffi.min_ffi.RosterMemberInfo

/**
 * Ed25519 half of a member's hybrid identity (core bytes 32..64, hex
 * characters 64..128), lowercase. It is the roster's block key and the
 * `relayedFromHex` of a post the owner relays, so it links a post to a
 * member. `null` when the identity hex is too short to hold it.
 */
fun memberEdHex(member: RosterMemberInfo): String? =
    member.memberIdentityHex
        .takeIf { it.length >= 128 }
        ?.substring(64, 128)
        ?.lowercase()

/**
 * TASK-190: what a roster screen calls a member — the contact name for its
 * address, else the first eight characters of that address (as group chat
 * does), never the 4032-character identity hex.
 */
fun memberLabel(destHashHex: String, nameFor: (String) -> String?): String =
    nameFor(destHashHex) ?: destHashHex.take(8)

/**
 * TASK-190: the author line of a relayed post. [edToDest] maps a member's
 * [memberEdHex] to its address; an author the list does not know yet keeps
 * the key prefix it showed before.
 */
fun relayAuthorLabel(
    relayedFromHex: String,
    edToDest: Map<String, String>,
    nameFor: (String) -> String?,
): String {
    val dest = edToDest[relayedFromHex.lowercase()] ?: return "${relayedFromHex.take(8)}…"
    return memberLabel(dest, nameFor)
}

/** [memberEdHex] → address for every member that has one. */
fun edToDestMap(members: List<RosterMemberInfo>): Map<String, String> =
    members.mapNotNull { m -> memberEdHex(m)?.let { it to m.memberDestHashHex } }.toMap()
