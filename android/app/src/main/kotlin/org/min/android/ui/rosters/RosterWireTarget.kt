// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.RosterMemberInfo

/**
 * ROSTER-DESTHASH: the address to which the roster's wire signals go
 * (`sendRosterRemove` / `sendRosterLeave`). The value **comes from Rust**
 * ready-made; Kotlin neither derives it nor recomputes it.
 *
 * This used to hold `pubkeyHexToDestHashHex` (`RosterHash.kt`) — a mirror of
 * `PublicIdentity::hash()`, which computed `SHA-256(pubkey)[..16]` from a
 * 128-character hex. It was wrong twice, and silently:
 *  1. The FFI gives a hybrid identity (2016 B = 4032 characters) — the "exactly 128" gate
 *     never ran, the function always returned `null`, and neither signal
 *     went out even once;
 *  2. even with the right length, the formula gave the identity hash, while peers are addressed by
 *     **LXMF delivery dest** (`path_table` is keyed by it, and the receiving
 *     side checks `lxmf.source_hash` — also the delivery dest). Both values have the
 *     width `AddressWidth.BYTES`, so the substitution is caught neither by the compiler
 *     nor by the eye.
 *
 * Hence the rule: beyond the FFI boundary there are no formulas — there is a field that the core
 * computed in Rust (`min-ffi::lxmf_dest_hash_hex`).
 */
fun memberWireTarget(member: RosterMemberInfo): String = member.memberDestHashHex

/** The owner's address for the roster — the same contract, see [memberWireTarget]. */
fun ownerWireTarget(roster: RosterInfo): String = roster.ownerDestHashHex
