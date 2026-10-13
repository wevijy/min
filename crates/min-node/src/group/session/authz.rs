// SPDX-License-Identifier: Apache-2.0
//! The HUNT-C2 commit gate: why a commit is refused (`CommitRefusal`) and
//! the pure rule that decides it (`authorize_commit`). Moved out of
//! `group/session.rs` verbatim (TASK-322).

use super::*;

/// Why the gate refused. The variants are the rows of the refusal
/// table of design `GROUP-ROLE-CERTS-V2`.
///
/// Every row is final. The role is a function of the state the
/// commit applies to (§6.4), so no knowledge the node can receive later turns
/// a refusal into an admission, and a refused commit is dropped, not queued.
/// A leaf carrying a forbidden extension (V0) never reaches the gate —
/// `require_commit_leaves_valid` fails `apply_commit_gated` with its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CommitRefusal {
    /// §6.5 rows 1-2: the committer's role, as `F` gives it over the state
    /// before the commit, did not permit the Add or the Remove.
    NotPermitted,
    /// §6.5 row 3: the signer is not a member (`sender_is_member`).
    NotAMember,
    /// §6.5 row 4: a proposal outside {Add, Remove, GCE}.
    OffListProposal,
    /// §6.5 row 6: the commit rewrites the GroupContext extensions of a group
    /// that has no role registry for `V` to check the rewrite against.
    TouchesGce,
    /// §6.5 row 5: the LXMF sender is not the MLS committer.
    SignerIsNotSender,
    /// §6.5 row 7: the commit removes the key the owner binding names (V7a).
    RemovesTheBindingOwner,
}

/// HUNT-C2: may the committer land this commit? Pure over the commit
/// summary, so the rule is testable without an MLS scene. `target_role`
/// names the role of a removed member by its credential.
///
/// `committer_role` is what `F` gives the committer's key over the
/// state before the commit — the same value on every member and on the
/// newcomer, so an Add and a Remove read one role
/// (`INVITE-AUTHORITY-ONE-PREDICATE`).
///
/// `binding_owner_key` is the signature key the owner binding
/// names (`None` outside an owned group); nobody but its holder removes her.
pub(super) fn authorize_commit(
    info: &min_ratchet::CommitAuthInfo,
    committer_role: Role,
    ctx: GroupCtx,
    target_role: impl Fn(&[u8]) -> Role,
    binding_owner_key: Option<&[u8]>,
) -> Result<(), CommitRefusal> {
    // An external commit joins its own signer without an Add
    // proposal, so the Invite check below never sees it, and openmls accepts
    // one whatever the wire-format policy says. Min builds no external commit
    // and sends a group no proposal outside Add, Remove and GCE, so either is
    // refused before any role is read.
    if !info.sender_is_member {
        return Err(CommitRefusal::NotAMember);
    }
    if !info.proposals_on_allow_list {
        return Err(CommitRefusal::OffListProposal);
    }
    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner binding lives in the
    // GroupContext extensions. Where the group carries a registry,
    // `V` checks the rewrite right after this gate (`facts` is `Some`);
    // without one nothing checks it, and no role may land it.
    if info.touches_gce && info.facts.is_none() {
        return Err(CommitRefusal::TouchesGce);
    }
    // Add ⇒ the actor needs Invite (takes Openness into account via ctx).
    if info.has_add() && !can(committer_role, Action::Invite, None, ctx) {
        return Err(CommitRefusal::NotPermitted);
    }
    // `can` ranks a co-owner as `Owner` and lets `Owner` kick
    // `Owner`, so a co-owner's Remove of the binding owner passed the Kick
    // check below at every receiver; the sender-side `MemberIsOwner` is one
    // skipped call for a modified client. The owner's own leave is not in
    // `removed_others` (her own proposal, or she commits it), so it stays.
    // Credentials are signature keys in an owned group (design R6).
    if binding_owner_key.is_some_and(|owner| info.removed_others().any(|cred| cred == owner)) {
        return Err(CommitRefusal::RemovesTheBindingOwner);
    }
    // Remove of someone else ⇒ Kick with the hierarchy against the target's role.
    let kick_allowed = info.removed_others().all(|removed_cred| {
        can(
            committer_role,
            Action::Kick,
            Some(target_role(removed_cred)),
            ctx,
        )
    });
    if kick_allowed {
        Ok(())
    } else {
        Err(CommitRefusal::NotPermitted)
    }
}
