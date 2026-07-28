//! GROUP-ROLES S1 — ролевая модель прав группы/канала (Path 2 дизайн,
//! `plans/group-roles-permissions.md`).
//!
//! Чистая политика авторизации: [`Role`], [`Action`], [`can`]. Носитель ролей —
//! per-group [`RoleTable`] в group-entry blob V4 (codec в `group_session.rs`);
//! этот модуль I/O не делает. Подпись + wire-доставка `min:role_change` =
//! слайсы S2-S4, enforcement в receive-handler = S3.
//!
//! Контекст:
//! - RFC 9750: MLS не несёт авторизации — роли строятся на app-layer.
//! - Прецедент модели — SimpleX Chat: owner/admin/member + иерархия «действие
//!   применимо лишь к роли ≤ своей»; стартовую роль новичку назначает invite-
//!   source (TOFU, слайс S5).

use min_identity::ADDRESS_LEN;
use std::collections::BTreeMap;

/// Роль участника в группе.
///
/// **Дискриминанты стабильны** — пишутся в blob V4 ([`Role::to_u8`]) и в wire
/// `min:role_change` (S2). НЕ переупорядочивать и НЕ менять значения.
/// `3` (Moderator) и `4` (Observer) зарезервированы под расширение SimpleX-
/// набора; в MVP не используются (decided 2026-06-13: только owner/admin/member).
///
/// Порядок объявления (`Owner` первым) даёт «привилегированный сначала», но
/// для сравнения привилегий используйте [`Role::rank`] (Owner = высшая) —
/// числовой дискриминант инвертирован относительно привилегии умышленно
/// (стабильность wire важнее, чем совпадение с `Ord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Owner,
    Admin,
    Member,
}

impl Role {
    /// Стабильный байт для blob/wire. Owner=0, Admin=1, Member=2.
    pub fn to_u8(self) -> u8 {
        match self {
            Role::Owner => 0,
            Role::Admin => 1,
            Role::Member => 2,
        }
    }

    /// Обратное к [`Role::to_u8`]. `None` для зарезервированных/неизвестных
    /// дискриминантов (3=Moderator, 4=Observer ещё не в MVP) — caller решает
    /// fail-closed (drop blob/wire-record).
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Role::Owner),
            1 => Some(Role::Admin),
            2 => Some(Role::Member),
            _ => None,
        }
    }

    /// Ранг привилегии: **выше = больше прав**. Owner=2, Admin=1, Member=0.
    /// Используется для иерархии «действие применимо к роли ≤ своей»
    /// (SimpleX-правило). Отдельно от [`Role::to_u8`] (wire-дискриминант
    /// инвертирован) — не смешивать.
    pub fn rank(self) -> u8 {
        match self {
            Role::Owner => 2,
            Role::Admin => 1,
            Role::Member => 0,
        }
    }
}

/// Привилегированное действие над группой. Стартовый набор (decided 2026-06-13),
/// расширяемо. `PromoteDemote` покрывает и повышение, и понижение роли.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Invite,
    Kick,
    Write,
    Reaction,
    PromoteDemote,
}

/// Открытость группы — влияет на право `Member` приглашать. `Open` ⇒ любой
/// member зовёт; `Closed` ⇒ только Owner/Admin. Persisted в blob V4; дефолт
/// миграции = `Closed` (текущее поведение: invite owner-driven).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Openness {
    Closed,
    Open,
}

impl Openness {
    /// Стабильный байт для blob V4. Closed=0, Open=1.
    pub fn to_u8(self) -> u8 {
        match self {
            Openness::Closed => 0,
            Openness::Open => 1,
        }
    }

    /// Обратное к [`Openness::to_u8`]. `None` для неизвестного байта
    /// (caller fail-closed).
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Openness::Closed),
            1 => Some(Openness::Open),
            _ => None,
        }
    }
}

/// Тип группы — влияет на право `Member` писать. `Group` ⇒ пишут все члены
/// (MLS group-ratchet); `Channel` ⇒ пишет только Owner/Admin (broadcast).
/// НЕ хранится в blob V4 — живёт в roster SQL (`RosterPolicy`, min-store);
/// caller подаёт его в [`can`] для write-проверки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Group,
    Channel,
}

/// Контекст группы для [`can`]: открытость (invite) + тип (write).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupCtx {
    pub openness: Openness,
    pub kind: GroupKind,
}

/// Per-group таблица ролей: `member_dest_hash → Role`. BTreeMap для
/// детерминированной сериализации в blob V4 (как `blocked`).
pub type RoleTable = BTreeMap<[u8; ADDRESS_LEN], Role>;

/// Чистая проверка прав (матрица §3 дизайн-дока). Возвращает `true`, если
/// `actor` вправе выполнить `action` (над `target`, если действие адресное).
///
/// `target` обязателен для адресных действий (`Kick`, `PromoteDemote`) —
/// `None` ⇒ `false`. Для `Invite`/`Write`/`Reaction` игнорируется.
///
/// **Иерархия (SimpleX):** адресное действие применимо к роли ≤/<  ранга
/// актора (см. таблицу). `Kick` допускает равный ранг (`≤`), `PromoteDemote`
/// — строго ниже (`<`).
///
/// **Граница слайса:** валидация *нового* значения роли (`new_role ≤ actor`,
/// `new_role != Owner` для admin) — НЕ здесь; её добавляет receive-handler
/// S3 поверх `can(actor, PromoteDemote, target)` (§5 дизайн-дока). Этот
/// `can` отвечает на «вправе ли актор трогать роль target вообще».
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
        // Стабильность дискриминантов (wire-контракт).
        assert_eq!(Role::Owner.to_u8(), 0);
        assert_eq!(Role::Admin.to_u8(), 1);
        assert_eq!(Role::Member.to_u8(), 2);
        // Зарезервированные/неизвестные → None (fail-closed).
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
        // Owner/Admin зовут всегда; Member — только в Open.
        for ctx in [OPEN_GROUP, CLOSED_GROUP] {
            assert!(can(Role::Owner, Action::Invite, None, ctx));
            assert!(can(Role::Admin, Action::Invite, None, ctx));
        }
        assert!(can(Role::Member, Action::Invite, None, OPEN_GROUP));
        assert!(!can(Role::Member, Action::Invite, None, CLOSED_GROUP));
    }

    #[test]
    fn write_matrix() {
        // Owner/Admin пишут всегда; Member — в group, не в channel.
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
        // Member не кикает никого.
        for t in [Role::Owner, Role::Admin, Role::Member] {
            assert!(!can(Role::Member, Action::Kick, Some(t), CLOSED_GROUP));
        }
        // Admin кикает target ≤ Admin (Admin и Member), не Owner.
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
        // Owner кикает кого угодно (target ≤ Owner).
        for t in [Role::Owner, Role::Admin, Role::Member] {
            assert!(can(Role::Owner, Action::Kick, Some(t), CLOSED_GROUP));
        }
        // Адресное действие без target → false.
        assert!(!can(Role::Owner, Action::Kick, None, CLOSED_GROUP));
    }

    #[test]
    fn promote_demote_matrix_strict_hierarchy() {
        // Member не управляет ролями.
        for t in [Role::Owner, Role::Admin, Role::Member] {
            assert!(!can(
                Role::Member,
                Action::PromoteDemote,
                Some(t),
                CLOSED_GROUP
            ));
        }
        // Admin управляет только строго ниже (Member), не Admin/Owner.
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
        // Owner управляет Admin/Member, но не другим Owner (`<`, не `≤`).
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
        // Без target → false.
        assert!(!can(Role::Owner, Action::PromoteDemote, None, CLOSED_GROUP));
    }
}
