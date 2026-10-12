// SPDX-License-Identifier: Apache-2.0
//! Role model of group/channel rights: a pure authorization policy [`Role`],
//! [`Action`], [`can`]; this module does no I/O.
//!
//! A role is a function `F` of the group state: it is given by the role registry in the
//! GroupContext extension `0xFF50` (`min_ratchet::role_registry`), and is changed only by a
//! GCE commit, which members verify (`V`) before merging
//! (`GROUP-ROLE-CERTS-V2`). The owner is the owner-binding key; anyone who is absent
//! from both it and the registry is read by `F` as `Member`.
//!
//! Context:
//! - RFC 9750: MLS carries no authorization — roles are built at the app layer.
//! - The precedent for the model is SimpleX Chat: owner/admin/member + a hierarchy "an action
//!   applies only to a role ≤ one's own".

/// Member role in a group.
///
/// **Discriminants are stable** — they are read from the legacy blob V4–V7
/// ([`Role::to_u8`]) and go as a byte through the FFI (`ChangeGroupRole`,
/// `GroupRoleChanged`). DO NOT reorder them and DO NOT change the values.
/// `3` (Moderator) and `4` (Observer) are reserved for extending the SimpleX-
/// set; not used in the MVP (decided 2026-06-13: only owner/admin/member).
///
/// The declaration order (`Owner` first) gives "privileged first", but
/// for comparing privileges use [`Role::rank`] (Owner = highest) —
/// the numeric discriminant is deliberately inverted relative to privilege
/// (wire stability matters more than matching `Ord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The holder of the owner-binding key; highest rank.
    Owner,
    /// A member the role registry raises above `Member`.
    Admin,
    /// Anyone absent from the owner binding and the registry; lowest rank.
    Member,
}

impl Role {
    /// Stable byte for blob/wire. Owner=0, Admin=1, Member=2.
    pub fn to_u8(self) -> u8 {
        match self {
            Role::Owner => 0,
            Role::Admin => 1,
            Role::Member => 2,
        }
    }

    /// The inverse of [`Role::to_u8`]. `None` for reserved/unknown
    /// discriminants (3=Moderator, 4=Observer, not yet in the MVP) — the caller decides
    /// fail-closed (drop blob/wire-record).
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Role::Owner),
            1 => Some(Role::Admin),
            2 => Some(Role::Member),
            _ => None,
        }
    }

    /// Privilege rank: **higher = more rights**. Owner=2, Admin=1, Member=0.
    /// Used for the hierarchy "an action applies to a role ≤ one's own"
    /// (SimpleX rule). Separate from [`Role::to_u8`] (the wire discriminant
    /// is inverted) — do not mix them.
    pub fn rank(self) -> u8 {
        match self {
            Role::Owner => 2,
            Role::Admin => 1,
            Role::Member => 0,
        }
    }
}

/// A privileged action on the group. Starting set (decided 2026-06-13),
/// extensible. `PromoteDemote` covers both promotion and demotion of a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Add someone to the group; a `Member` may only in an `Open` group.
    Invite,
    /// Remove a member of the same or a lower rank; Owner/Admin only.
    Kick,
    /// Post a message; a `Member` may only in a `Group`, not a `Channel`.
    Write,
    /// React to a message; every role may.
    Reaction,
    /// Change the role of a strictly lower rank; Owner/Admin only.
    PromoteDemote,
}

/// Group openness — affects the right of `Member` to invite. `Open` ⇒ any
/// member invites; `Closed` ⇒ only Owner/Admin. Persisted in blob V4; the default
/// of the migration = `Closed` (current behaviour: invites are owner-driven).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Openness {
    /// Only Owner/Admin invite.
    Closed,
    /// Any member invites.
    Open,
}

impl Openness {
    /// Stable byte for blob V4. Closed=0, Open=1.
    pub fn to_u8(self) -> u8 {
        match self {
            Openness::Closed => 0,
            Openness::Open => 1,
        }
    }

    /// The inverse of [`Openness::to_u8`]. `None` for an unknown byte
    /// (caller fail-closed).
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Openness::Closed),
            1 => Some(Openness::Open),
            _ => None,
        }
    }
}

/// Group type — affects the right of `Member` to write. `Group` ⇒ all members write
/// (MLS group-ratchet); `Channel` ⇒ only Owner/Admin write (broadcast).
/// NOT stored in blob V4 — lives in the roster SQL (`RosterPolicy`, min-store);
/// the caller passes it into [`can`] for the write check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    /// Every member writes.
    Group,
    /// Only Owner/Admin write; members read.
    Channel,
}

/// Group context for [`can`]: openness (invite) + type (write).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupCtx {
    /// Who may invite.
    pub openness: Openness,
    /// Who may write.
    pub kind: GroupKind,
}

/// Pure permission check (matrix §3 of the design doc). Returns `true` if
/// `actor` may perform `action` (on `target`, if the action is addressed).
///
/// `target` is required for addressed actions (`Kick`, `PromoteDemote`) —
/// `None` ⇒ `false`. Ignored for `Invite`/`Write`/`Reaction`.
///
/// **Hierarchy (SimpleX):** an addressed action applies to a role ≤/< the rank
/// of the actor (see the table). `Kick` allows an equal rank (`≤`), `PromoteDemote`
/// — strictly lower (`<`).
///
/// **Slice boundary:** validation of the *new* role value (`new_role ≤ actor`,
/// `new_role != Owner` for admin) is NOT here; the S3 receive handler adds it
/// on top of `can(actor, PromoteDemote, target)` (§5 of the design doc). This
/// `can` answers "whether the actor may touch the target's role at all".
pub fn can(actor: Role, action: Action, target: Option<Role>, ctx: GroupCtx) -> bool {
    match action {
        Action::Invite => match actor {
            Role::Owner | Role::Admin => true,
            Role::Member => ctx.openness == Openness::Open,
        },
        Action::Write => match actor {
            Role::Owner | Role::Admin => true,
            Role::Member => ctx.kind == GroupKind::Group,
        },
        Action::Reaction => true,
        Action::Kick => match (actor, target) {
            (Role::Owner | Role::Admin, Some(t)) => t.rank() <= actor.rank(),
            _ => false,
        },
        Action::PromoteDemote => match (actor, target) {
            (Role::Owner | Role::Admin, Some(t)) => t.rank() < actor.rank(),
            _ => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPEN_GROUP: GroupCtx = GroupCtx {
        openness: Openness::Open,
        kind: GroupKind::Group,
    };
    const CLOSED_GROUP: GroupCtx = GroupCtx {
        openness: Openness::Closed,
        kind: GroupKind::Group,
    };
    const CLOSED_CHANNEL: GroupCtx = GroupCtx {
        openness: Openness::Closed,
        kind: GroupKind::Channel,
    };

    #[test]
    fn role_u8_roundtrip_and_reserved() {
        for r in [Role::Owner, Role::Admin, Role::Member] {
            assert_eq!(Role::from_u8(r.to_u8()), Some(r));
        }
        // Stability of the discriminants (wire contract).
        assert_eq!(Role::Owner.to_u8(), 0);
        assert_eq!(Role::Admin.to_u8(), 1);
        assert_eq!(Role::Member.to_u8(), 2);
        // Reserved/unknown → None (fail-closed).
        assert_eq!(Role::from_u8(3), None); // Moderator (reserved)
        assert_eq!(Role::from_u8(4), None); // Observer (reserved)
        assert_eq!(Role::from_u8(255), None);
    }

    #[test]
    fn openness_u8_roundtrip() {
        for o in [Openness::Closed, Openness::Open] {
            assert_eq!(Openness::from_u8(o.to_u8()), Some(o));
        }
        assert_eq!(Openness::Closed.to_u8(), 0);
        assert_eq!(Openness::Open.to_u8(), 1);
        assert_eq!(Openness::from_u8(2), None);
    }

    #[test]
    fn rank_ordering_owner_highest() {
        assert!(Role::Owner.rank() > Role::Admin.rank());
        assert!(Role::Admin.rank() > Role::Member.rank());
    }

    #[test]
    fn invite_matrix() {
        // Owner/Admin always invite; Member only in Open.
        for ctx in [OPEN_GROUP, CLOSED_GROUP] {
            assert!(can(Role::Owner, Action::Invite, None, ctx));
            assert!(can(Role::Admin, Action::Invite, None, ctx));
        }
        assert!(can(Role::Member, Action::Invite, None, OPEN_GROUP));
        assert!(!can(Role::Member, Action::Invite, None, CLOSED_GROUP));
    }

    #[test]
    fn write_matrix() {
        // Owner/Admin always write; Member in a group, not in a channel.
        for ctx in [CLOSED_GROUP, CLOSED_CHANNEL] {
            assert!(can(Role::Owner, Action::Write, None, ctx));
            assert!(can(Role::Admin, Action::Write, None, ctx));
        }
        assert!(can(Role::Member, Action::Write, None, CLOSED_GROUP));
        assert!(!can(Role::Member, Action::Write, None, CLOSED_CHANNEL));
    }

    #[test]
    fn reaction_matrix_all_allowed() {
        for actor in [Role::Owner, Role::Admin, Role::Member] {
            assert!(can(actor, Action::Reaction, None, CLOSED_CHANNEL));
        }
    }

    #[test]
    fn kick_matrix_hierarchy() {
        // Member kicks no one.
        for t in [Role::Owner, Role::Admin, Role::Member] {
            assert!(!can(Role::Member, Action::Kick, Some(t), CLOSED_GROUP));
        }
        // Admin kicks target ≤ Admin (Admin and Member), not Owner.
        assert!(can(
            Role::Admin,
            Action::Kick,
            Some(Role::Admin),
            CLOSED_GROUP
        ));
        assert!(can(
            Role::Admin,
            Action::Kick,
            Some(Role::Member),
            CLOSED_GROUP
        ));
        assert!(!can(
            Role::Admin,
            Action::Kick,
            Some(Role::Owner),
            CLOSED_GROUP
        ));
        // Owner kicks anyone (target ≤ Owner).
        for t in [Role::Owner, Role::Admin, Role::Member] {
            assert!(can(Role::Owner, Action::Kick, Some(t), CLOSED_GROUP));
        }
        // Addressed action without target → false.
        assert!(!can(Role::Owner, Action::Kick, None, CLOSED_GROUP));
    }

    #[test]
    fn promote_demote_matrix_strict_hierarchy() {
        // Member does not manage roles.
        for t in [Role::Owner, Role::Admin, Role::Member] {
            assert!(!can(
                Role::Member,
                Action::PromoteDemote,
                Some(t),
                CLOSED_GROUP
            ));
        }
        // Admin manages only strictly lower (Member), not Admin/Owner.
        assert!(can(
            Role::Admin,
            Action::PromoteDemote,
            Some(Role::Member),
            CLOSED_GROUP
        ));
        assert!(!can(
            Role::Admin,
            Action::PromoteDemote,
            Some(Role::Admin),
            CLOSED_GROUP
        ));
        assert!(!can(
            Role::Admin,
            Action::PromoteDemote,
            Some(Role::Owner),
            CLOSED_GROUP
        ));
        // Owner manages Admin/Member, but not other Owners (`<`, not `≤`).
        assert!(can(
            Role::Owner,
            Action::PromoteDemote,
            Some(Role::Admin),
            CLOSED_GROUP
        ));
        assert!(can(
            Role::Owner,
            Action::PromoteDemote,
            Some(Role::Member),
            CLOSED_GROUP
        ));
        assert!(!can(
            Role::Owner,
            Action::PromoteDemote,
            Some(Role::Owner),
            CLOSED_GROUP
        ));
        // Without target → false.
        assert!(!can(Role::Owner, Action::PromoteDemote, None, CLOSED_GROUP));
    }
}
