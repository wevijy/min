// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F4: per-узел registry MLS-групп + pending-invite state-machine.
//!
//! В отличие от [`crate::ratchet_session::RatchetRegistry`] (1:1 PQXDH/MLS
//! handshake-сессии), `GroupRegistry` хранит **группы N≥2 членов** и
//! **долго-живущий singleton-Identity** на узел — это load-bearing для
//! Welcome-decode (private init-key KeyPackage'а живёт в
//! `Identity.provider.storage()`; per-handshake Identity сломал бы Bob'а,
//! который генерирует KP сейчас, а Welcome от Alice получает позже).
//!
//! Pre-join состояние рестарт переживает: снимок singleton-`Identity` (вместе
//! с приватными init-key выданных KeyPackage'ей) и карты приглашений лежат в
//! sealed `group_prejoin` (`0025_group_prejoin`), write-through на выдаче KP и
//! restore в том же boot-`spawn_blocking`, что и `restore_from_store`.
//! В RAM намеренно оставлена одна карта — `buffered_app_msgs`: её потеря
//! ничего не хоронит (нерасшифрованные app-msg'и приезжают снова).
//!
//! Scope F4 (advisor 2026-05-27):
//! - `create_group` (Identity-per-group, Session::create_group + save).
//! - `handle_kp_request` (singleton pre-join Identity, `keypackage()`).
//! - `handle_kp_response` (lookup pending, add_member, save_cas, выдать Welcome).
//! - `handle_welcome` (join_from_welcome через singleton, save).
//! - `gc_expired_pending` (1h TTL, mirror handshake gc_expired pattern).
//!
//! Send-path для kp_req/kp_resp/welcome = **clear LXMF (signed only, без
//! PQXDH-обёртки)** — весь групповой meta идёт `send_opportunistic`.
//! PQXDH-protected Welcome поверх Link-tunnel по-прежнему НЕ сделан: предмет
//! живой, но отдельной задачей не заведён.
//!
//! Commit fan-out существующим членам — НЕ F4 (в 2-node first-invite
//! «существующих» нет). Это F6 (multi-recipient distribution).

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use min_identity::PrivateIdentity;
use min_ratchet::role_registry::{EffectiveRole, Entry, EntryRole, Registry, SigningKey};
use min_ratchet::{Identity, RatchetError, Session, WelcomeArtifacts};

use crate::roles::{can, Action, GroupCtx, GroupKind, Openness, Role};

/// GROUP-ROLES S6c: per-target LWW-регистр admin-block (синк между узлами).
/// `member_dest_hash → (blocked, last_ts)`. Presence c `true` = заблокирован,
/// `false` = tombstone (разблокирован на `ts`) — tombstone обязателен, иначе
/// replayed старый block после unblock'а перезаблокировал бы. `ts` = подписанный
/// LXMF-timestamp действия (S6a-паттерн). BTreeMap ⇒ детерминированная
/// сериализация.
type BlockTable = BTreeMap<[u8; ADDRESS_LEN], (bool, f64)>;

/// Запись таблицы `blocked` (и legacy `role_table` V5-V7) в entry-blob:
/// `dest_hash ‖ u8 (blocked|role) ‖ f64-bits LE`.
///
/// Выражено через [`ADDRESS_LEN`], а не числом: до cutover'а 16→24 здесь стояло
/// 25 (`16+1+8`), смена ширины его не тронула, и оценка ёмкости молча съехала.
const ENTRY_TABLE_REC_LEN: usize = ADDRESS_LEN + 1 + 8;

/// Минимальная запись `dest_hash → credential` в entry-blob: адрес плюс `u32`
/// длины credential'а (сам credential может быть пустым).
///
/// Служит нижней оценкой размера записи, которой ограничивается `with_capacity`
/// при декодировании: иначе `n` из недоверенного blob'а аллоцирует гигабайты.
const ENTRY_MAP_REC_MIN_LEN: usize = ADDRESS_LEN + 4;

/// GROUP-ROLES S6c: миграция legacy `blocked` (bare `BTreeSet` dest_hash из
/// blob V1-V5, где LWW ещё не было) → [`BlockTable`]: каждый = `(true, 0.0)`
/// (заблокирован, baseline-ts ⇒ любое реальное signed-действие с `ts>0`
/// перекроет).
fn migrate_blocked_set(set: BTreeSet<[u8; ADDRESS_LEN]>) -> BlockTable {
    set.into_iter().map(|dh| (dh, (true, 0.0))).collect()
}
use sha2::{Digest, Sha256};
use thiserror::Error;

/// TTL pending-invite: 1 час. Owner перенаправляет KP-запросы; если за
/// час Bob не ответил — UI получает `GroupMemberInviteFailed{reason=
/// "timeout"}`. Внутри этого часа `kp_req` повторяется автоматически —
/// тик `KP_REQ_RETRY_INTERVAL` (5 с) поверх [`GroupRegistry::pending_invites_due`].
pub const PENDING_INVITE_TTL_MS: i64 = 3_600_000;

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: how many prompt rows one sender
/// may hold. One, and it is the only one of the three limits below that is
/// **derived** rather than chosen: the question is about the identity of the
/// sender, so a second simultaneous question about the same identity gives
/// the user nothing he could decide differently. A new Welcome from a sender
/// who already has a row replaces it, and the row counts the replacements.
///
/// The rule holds by construction — [`GroupRegistry::pending_invite_offers`]
/// is keyed by sender — so the constant names the number rather than
/// enforcing it.
pub const UNPINNED_INVITE_PROMPTS_PER_SENDER: usize = 1;

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: how many prompt rows the queue
/// holds at once.
///
/// **A chosen value, not a derived one.** It caps two things, both on the
/// victim's side: how many questions the user keeps in front of him, and how
/// many Welcome bytes the prejoin snapshot carries (up to 16 × 8192 B = 128 KB
/// at [`min_lxmf::MAX_WELCOME_BYTES`]). The order of magnitude is borrowed
/// from the neighbours already visible in this code — `BUFFER_PER_GROUP_MAX`
/// and `MAX_ROLE_REGISTRY_ENTRIES` — which is an analogy and not a
/// derivation: any value well under 64 would serve as well. Whether
/// it stays is still open (design `GROUP-ROLE-CERTS-V2`), so
/// it lives here alone and no call site repeats it.
pub const UNPINNED_INVITE_PROMPTS_MAX: usize = 16;

/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: how many of the
/// [`UNPINNED_INVITE_PROMPTS_MAX`] rows senders we have never written to may
/// occupy.
///
/// Without this the queue is captured for free: 16 addresses cost an attacker
/// nothing (a slim announce may name any address), and 32 messages an hour
/// hold all 16 rows — after which every honest unpinned invite is refused and
/// neither side is told why. The remaining rows are out of his reach **by
/// construction**: to take one he needs the victim to have written to him
/// first, and that row is created by the victim's own action
/// ([`min_store::Store::outbox_has_any_to`]).
///
/// The value itself does not change the capture — these rows are taken for
/// free whatever it is — it only sets how much room the unknown path has in
/// quiet times. A chosen value; whether it stays is still open
/// (design `GROUP-ROLE-CERTS-V2`).
pub const UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX: usize = 4;

/// `ROLE-LWW-TS-ATTACKER-CHOSEN`: потолок опережения часов, в пределах
/// которого чужой LXMF-timestamp принимается как токен порядка LWW.
///
/// Порядок в [`GroupRegistry::apply_member_block`] задаёт `timestamp` **самого
/// отправителя**. Единственная санитария на приёме — `finite_or_zero` в
/// `min-lxmf` (NaN/±Inf → 0.0); верхней границы у неё нет, и Admin, поставивший
/// `ts = 1e18`, получал регистр, который никакое честное действие владельца
/// (у того ts — настоящее время) больше не перебивает: понижение роли молча
/// возвращает `Ok(None)` без события, а блокировка адреса становится вечной во
/// всех группах сразу ([`GroupRegistry::is_blocked_anywhere`]).
///
/// 300 с — заведомо больше расхождения часов между честными узлами и заведомо
/// меньше срока, на который стоит отдавать LWW-регистр в чужие руки.
pub const MAX_TS_SKEW_SECS: f64 = 300.0;

/// Зажимает чужой LWW-timestamp потолком `now_secs + `[`MAX_TS_SKEW_SECS`].
///
/// Не fail-closed намеренно: узел с убежавшими вперёд часами обязан остаться
/// работоспособным — он лишь теряет привилегию «мой ts всегда новее». Нижняя
/// граница не нужна: устаревший ts и так не доминирует.
///
/// `NaN` сюда доходить не должен (`finite_or_zero` его уже снял), но сравнение
/// выбрано так, что `NaN` проходит НЕ зажатым и затем не доминирует ни над чем
/// — в отличие от `f64::min`, который вернул бы на нём сам потолок.
pub fn clamp_lww_ts(ts: f64, now_secs: f64) -> f64 {
    let ceiling = now_secs + MAX_TS_SKEW_SECS;
    if ts > ceiling {
        ceiling
    } else {
        ts
    }
}

/// SEC-1 P1: LXMF dest_hash для `me` (owner-сторона `create_group`).
///
/// Зеркало приватного `my_lxmf_dest_hash` в `node.rs:3784` — деривация
/// `lxmf/delivery` Destination'а из `PublicIdentity`. Вынесено сюда чтобы
/// `create_group` мог записать owner_dest_hash в `GroupEntry` без зависимости
/// от node.rs (group_session = lower layer). Failure-path (Destination
/// derivation error) даёт zero-hash — defensive, mirror node.rs.
fn my_lxmf_dest_hash_for_owner(me: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

/// `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: потолок числа записей в
/// LWW-таблице одной группы (`blocked`).
///
/// Обе таблицы принимают `target_dest` без проверки членства, и это
/// **намеренно** — блокируют обычно как раз не-члена (`kp_req`-спамера).
/// Ограничивать поэтому надо не множество адресов, а число записей: весь
/// entry-blob переэнкодится и CAS-сохраняется на КАЖДОЙ вставке, то есть
/// рост стоит O(n) на запись, а `is_blocked_anywhere` проходит таблицы всех
/// групп на каждом входящем `kp_req`. Драйвер — Owner/Admin, но платят все
/// члены: `min:member_block` подписан и применяется на каждом устройстве.
///
/// Значение — компромисс: 256 адресов на группу это больше, чем реальный
/// список спамеров, и всё ещё единицы килобайт blob'а.
pub const MAX_LWW_TABLE_ENTRIES: usize = 256;

/// `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: one step of the node clock
/// (`Clock::unix_secs_f64` counts milliseconds), by which an own block action
/// is stamped past the stored LWW ts.
const OWN_BLOCK_TS_STEP_SECS: f64 = 0.001;

/// `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: освободить место под НОВУЮ
/// запись LWW-таблицы, сняв самые старые по `ts`.
///
/// Вытеснение, а не отказ: отказ оставил бы необслуженной свежую блокировку —
/// то есть ровно того спамера, который пришёл последним, — тогда как
/// вытесняется запись, чей `ts` старше всех, и её эффект по умолчанию
/// восстановим (отсутствующая запись читается как `(не заблокирован, 0.0)` /
/// `Member`). Порядок детерминирован (`total_cmp` по `ts`, тайбрейк по
/// адресу), поэтому у всех членов группы вытесняется одна и та же запись.
///
/// `protect` — адрес, который снимать нельзя (owner: его запись несёт
/// `ts = 0.0` baseline и иначе вытеснялась бы первой).
fn evict_lww_over_cap<V: Copy>(
    table: &mut BTreeMap<[u8; ADDRESS_LEN], (V, f64)>,
    protect: Option<[u8; ADDRESS_LEN]>,
) {
    while table.len() >= MAX_LWW_TABLE_ENTRIES {
        let oldest = table
            .iter()
            .filter(|(dest, _)| protect != Some(**dest))
            .min_by(|a, b| a.1 .1.total_cmp(&b.1 .1).then_with(|| a.0.cmp(b.0)))
            .map(|(dest, _)| *dest);
        let Some(oldest) = oldest else {
            // Осталась одна защищённая запись — снимать нечего.
            break;
        };
        table.remove(&oldest);
    }
}

/// GROUP-FS F6 S3: минимальный интервал между повторами Welcome/Commit
/// fan-out'а. Owner перепосылает unack'd Welcome/Commit раз в 60s до
/// либо ack'а (successful decrypt от target_epoch), либо expire.
pub const OUTSTANDING_RETRY_MIN_MS: i64 = 60_000;

/// GROUP-FS F6 S3: TTL outstanding fan-out'а — после этого срока owner
/// отдаёт UI `GroupMemberInviteFailed{reason="commit-ack-timeout"}`.
/// Mirror `PENDING_INVITE_TTL_MS` для семантической симметрии.
///
/// `GROUP-CONTROL-NO-APPLY-ACK` decision 5 (2026-09-14): this IS the retry
/// budget for a silent/offline member — capped backoff, N tries over T
/// hours, not an unbounded auto-retry. `T` = this constant;
/// [`OUTSTANDING_RETRY_BUDGET_TRIES`] names `N`. After the budget is spent,
/// `GroupMemberInviteFailed` is the "не в сети" signal and further retry is
/// manual only (`NodeCommand::AddGroupMember` again).
pub const OUTSTANDING_EXPIRE_MS: i64 = PENDING_INVITE_TTL_MS;

/// `GROUP-CONTROL-NO-APPLY-ACK` decision 5: `N` in "N tries over T hours" —
/// named so no call site re-derives the budget from a magic number. Retries
/// fire every [`OUTSTANDING_RETRY_MIN_MS`] until [`OUTSTANDING_EXPIRE_MS`]
/// (`T`), so the cadence bounds the count structurally; this constant makes
/// that bound explicit for logs/UI rather than leaving `N` implicit.
pub const OUTSTANDING_RETRY_BUDGET_TRIES: i64 = OUTSTANDING_EXPIRE_MS / OUTSTANDING_RETRY_MIN_MS;

/// GROUP-FS F6 S3: DoS-кап на буферизованные app-msg'и на группу. Если
/// очередь полна — старейший дропается (FIFO), чтобы атакер не мог
/// раздуть память спамом нерасшифровываемых сообщений.
pub const BUFFER_PER_GROUP_MAX: usize = 16;

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`: DoS-кап на отложенные commit'ы на группу.
/// Кап МЕНЬШЕ [`BUFFER_PER_GROUP_MAX`] намеренно: каждый входящий commit
/// прогоняет всю очередь через `apply_commit_gated`, то есть очередь — это
/// множитель crypto-работы на пакет, а не просто память. 8 — потолок этого
/// множителя.
pub const DEFERRED_COMMITS_PER_GROUP_MAX: usize = 8;

/// Сколько отложенных записей группа держит НА ОДНОЙ epoch'е.
///
/// Очередь ключуется эпохой, а не только группой, потому что этого требует
/// строение цепочки: MLS линеен, поэтому применимым на epoch'е E может
/// оказаться ровно один commit, а честная цепочка занимает по записи на
/// эпоху — E, E+1, E+2. Без этой квоты один залп на одной эпохе забирал всю
/// очередь и уносил вместе с ней звенья ДРУГИХ эпох — замер
/// `group_deferred_queue_sybil`: 11 разных акторов по одной записи стирали
/// цепочку из трёх звеньев целиком (`honest_left = 0`).
///
/// **Кого квота запирает, а кого нет — читать вместе.** На гейт-ветке
/// атакующий заперт в одной корзине по построению: отказ гейта возможен
/// только на ТЕКУЩЕЙ эпохе жертвы, иначе commit до гейта не доходит. На
/// epoch-ветке этого нет — эпоха читается из публичной шапки и ничем не
/// проверяется, так что разложить залп по нескольким корзинам ничто не
/// мешает; квота ограничит его на каждой, но кап группы он всё равно
/// выберет. Замер (`sybil_entries_spread_across_epochs_…`): так
/// залп, пришедший первым, запирал цепочку целиком; лечение —
/// [`make_room_for`].
///
/// Почему 2, а не 1: две записи на эпоху нужны на гонку коммиттеров (два
/// члена коммитят одновременно; отставший не знает, чей commit победил).
/// Третья и далее на той же эпохе заведомо мертвы минимум в двух экземплярах
/// из трёх.
pub const DEFERRED_COMMITS_PER_EPOCH_MAX: usize = 2;

/// How long a deferred entry holds its slot before it yields it to a
/// newcomer that finds no room — the queue's clock, modelled on the KeyPackage
/// mint window (`handle_kp_request`).
///
/// Without it, whoever filled a bucket first held it until the victim reached
/// that epoch by another route: an attacker who got there before the honest
/// link kept every re-send of it out (`an_attacker_holding_a_link_bucket_…`).
///
/// Five fan-out retry periods: long enough that an honest entry is not bumped
/// by the next packet, short enough that the owner's re-sends
/// ([`OUTSTANDING_RETRY_MIN_MS`] apart until [`OUTSTANDING_EXPIRE_MS`]) keep
/// arriving long after an attacker's hold has run out.
pub const DEFERRED_COMMIT_HOLD_MS: i64 = 5 * OUTSTANDING_RETRY_MIN_MS;
const _: () = assert!(DEFERRED_COMMIT_HOLD_MS + OUTSTANDING_RETRY_MIN_MS < OUTSTANDING_EXPIRE_MS);

/// GROUP-FS F6 S3: TTL буферизованного app-msg'а. После этого срока
/// `gc_expired_buffered` дропает сообщение даже если flush не был
/// вызван (например, Commit потерян → буфер не очищается через flush).
pub const BUFFER_TTL_MS: i64 = 5 * 60_000;

/// GROUP-FS F6 S4: TTL дедуп-записи welcome'а. Замысел: на mesh-релее
/// один и тот же Welcome может прийти 3-5 раз (direct + relay-копии от
/// нескольких членов). Дедуп окно 5 минут — кратко достаточно, чтобы
/// reorder не вызвал второй join, но коротко чтобы legitimate повтор
/// (Alice ремув'нула Bob'а и заново пригласила его той же identity)
/// сработал.
pub const WELCOME_DEDUP_TTL_MS: i64 = 5 * 60_000;

/// `WELCOME-DEDUP-GC-NEVER-CALLED`: потолок дедуп-окна Welcome'ов.
///
/// Прежняя редакция полагалась на «реалистично десятки welcomes/час», и
/// потолка у карты не было вовсе; замер показал 500 001 запись и **RSS
/// +42 МБ** — темп задаёт отправитель, а не наша оценка, и хеш считается от
/// СЫРЫХ байт, то есть валидным Welcome'ом они быть не обязаны. Карта целиком
/// уезжает в sealed-blob `group_prejoin` на каждом write-through, поэтому её
/// размер — ещё и цена каждой записи снимка.
///
/// 4096 — с запасом больше любого честного релей-залпа (один Welcome приходит
/// 3-5 раз) и достаточно мало, чтобы снимок оставался дешёвым.
pub const MAX_WELCOME_DEDUP_ENTRIES: usize = 4096;

#[derive(Debug, Error)]
pub enum GroupRegistryError {
    #[error("min-ratchet error: {0}")]
    Ratchet(#[from] RatchetError),
    #[error("min-store error: {0}")]
    Store(String),
    #[error("registry: {0}")]
    Registry(String),
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: удалить члена нельзя — по его
    /// `dest_hash` не известен MLS-credential, а `remove_member_by_identity`
    /// принимает только его.
    ///
    /// Отдельный вариант, а не `Registry(String)`, потому что это **штатный
    /// отказ, который обязан доехать до UI**: администратор жмёт «удалить», и
    /// без события не происходит ровно ничего — ни удаления, ни сообщения.
    /// Строку разобрать наверху нельзя, а вариант — можно.
    #[error("member dest_hash={member_dest_hash} не сопоставлен MLS-credential'у")]
    MemberCredentialUnknown {
        group_id: String,
        member_dest_hash: String,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: цель удаления — владелец группы.
    ///
    /// Локальный `remove_member` собственной авторизации не делает (она живёт
    /// у получателей, в `apply_commit_gated`), поэтому без этой проверки
    /// администратор провернул бы epoch у себя, а все остальные отвергли бы
    /// его Commit по `can(Admin, Kick, Owner) = false`. Результат — не
    /// удаление, а тихий раскол группы: инициатор один на новой epoch'е.
    #[error("владелец группы не может быть удалён (dest_hash={member_dest_hash})")]
    MemberIsOwner {
        group_id: String,
        member_dest_hash: String,
    },
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: своих прав локальная сторона не
    /// проверяла вовсе — ни на Invite, ни на Kick. Вся авторизация жила у
    /// получателей (`apply_commit_gated`), поэтому неправомочное действие
    /// **успевало** провернуть epoch у инициатора, отвергалось всеми
    /// остальными и оставляло его одного на новой epoch'е: не отказ, а тихий
    /// раскол, о котором инициатору никто не сообщал.
    ///
    /// `target_role` = `None` для безадресных действий (`Invite`).
    #[error(
        "роль {actor_role:?} не даёт права на {action:?} (цель {target_role:?}) в группе {group_id}"
    )]
    NotAuthorized {
        group_id: String,
        action: Action,
        actor_role: Role,
        target_role: Option<Role>,
    },
    /// `GROUP-SIZE-CEILING-IS-SILENT`, Commit side: the Add would not fit its
    /// carrier, so it was refused before the commit merged. A normal refusal
    /// the inviter has to be told about, hence a variant and not a string.
    ///
    /// Before this, an over-cap Commit was refused only by the sender after
    /// the owner's epoch had moved: no member could follow, and the owner
    /// was left alone on the new epoch without a word.
    #[error(
        "приглашение в группу {} не влезает в носитель: {refused}",
        hex::encode(group_id)
    )]
    InviteTooLarge {
        group_id: Vec<u8>,
        refused: min_lxmf::GroupMetaTooLarge,
    },
    /// TASK-259: the Commit's epoch is below this node's, which is at
    /// `epoch` — a retry of a Commit already behind it. Not a failure: the
    /// caller acks `epoch` to whoever delivered it, or the sender retries it
    /// every `OUTSTANDING_RETRY_MIN_MS` until it expires.
    #[error("commit below epoch {epoch} of group {}", hex::encode(group_id))]
    PastEpoch { group_id: Vec<u8>, epoch: u64 },
}

/// Результат обработки incoming `min:kp_resp`. На success — caller строит
/// `build_mls_welcome` поверх `welcome_bytes` и шлёт к новому члену
/// (source_hash из kp_resp). `commit_bytes` рассылается existing-членам
/// (F6 S2): caller fan-out'ит HIT-only через path_table, используя
/// credentials из [`HandleKpRespOut::existing_members_credentials`].
#[derive(Debug, Clone)]
pub struct HandleKpRespOut {
    pub group_id: Vec<u8>,
    pub welcome_bytes: Vec<u8>,
    pub commit_bytes: Vec<u8>,
    /// GROUP-FS F6 S2: snapshot existing-членов **ДО** `add_member`
    /// (т.е. self + все прежние члены, ИСКЛЮЧАЯ нового). Для F4-кейса
    /// (initial add) — пустой (в группе был только owner). Caller
    /// fan-out'ит `commit_bytes` per-cred через path_table (mirror F5
    /// `SendGroupMessage` resolution: iterate + match `sign_pub_bytes`).
    pub existing_members_credentials: Vec<Vec<u8>>,
    /// GROUP-FS F6 S2: epoch группы ПОСЛЕ `add_member` (owner merge'ит
    /// pending commit сразу ⇒ инкрементируется). Эмитится в
    /// `GroupMemberAdded.new_epoch`.
    pub new_epoch: u64,
    /// GROUP-FS F6 S3: credential нового члена (вычисляется set-diff
    /// `other_members_credentials` after vs before). Owner записывает
    /// `Outstanding{kind=Welcome, target_cred=new_member_credential}`,
    /// чтобы ack'нуть Welcome при первом app-msg'е от Carol'ы.
    pub new_member_credential: Vec<u8>,
}

/// GROUP-FS F6 S3: тип отложенного fan-out'а. Owner хранит pending
/// Welcome (новому члену) и pending Commit (каждому existing-члену),
/// перепосылает раз в 60s до ack'а или expire.
///
/// The two role variants (`RoleChange`, `RoleCert`) are gone — a
/// role now travels inside a commit, and a commit rides `Commit`.
///
/// The payload is shared: one invite's Commit goes to every existing member,
/// so each of their queue rows holds the same `Arc`, not a copy. A copy per
/// row made the queue — and its sealed snapshot — grow as n × commit(n).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanoutKind {
    Welcome(Arc<[u8]>),
    Commit(Arc<[u8]>),
}

impl FanoutKind {
    /// Едет ли повтор единым add-пакетом (`build_mls_add_burst`).
    ///
    /// Burst собирает Welcome+Commit ОДНОГО приглашения и берётся в
    /// `node_loop` по `(group_id, target_epoch)`.
    ///
    /// Сплошной `match`, а не `matches!`: следующий вариант обязан выбрать
    /// сторону, а не получить `false` молчанием.
    pub fn rides_the_add_burst(&self) -> bool {
        match self {
            FanoutKind::Welcome(_) | FanoutKind::Commit(_) => true,
        }
    }
}

#[derive(Debug, Clone)]
struct OutstandingFanout {
    /// Cred целевого члена (для match'а ack-signal через
    /// `session.current_epoch()` после успешного decrypt'а app-msg'а).
    target_cred: Vec<u8>,
    /// Welcome(welcome_bytes) для нового члена или Commit(commit_bytes)
    /// для existing-членов.
    kind: FanoutKind,
    /// Epoch, до которого мы хотим довести target_cred. Ack rule:
    /// `observed_epoch >= target_epoch` ⇒ outstanding снимается.
    target_epoch: u64,
    /// Когда мы последний раз отправили (initial send или retry).
    /// Re-send каждые `OUTSTANDING_RETRY_MIN_MS` после этого момента.
    last_sent_ms: i64,
    /// Когда outstanding истекает. После expires_at_ms emit'им
    /// `GroupMemberInviteFailed{reason="commit-ack-timeout"}` и снимаем.
    expires_at_ms: i64,
}

/// Описание одной retry-операции для caller'а (node_loop) — что переслать,
/// кому, и куда (через path_table lookup по `target_cred`).
#[derive(Debug, Clone)]
pub struct OutstandingRetry {
    pub group_id: Vec<u8>,
    pub target_cred: Vec<u8>,
    pub kind: FanoutKind,
    /// `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`: epoch приглашения, которому
    /// принадлежит повтор. Один `add_member` двигает epoch на единицу и даёт
    /// один Welcome и одни commit-байты на всех старых членов, поэтому
    /// `(group_id, target_epoch)` называет ровно одно приглашение; по одному
    /// group_id повтор первого новичка уезжал с Welcome'ом последнего.
    pub target_epoch: u64,
}

/// Истёкший outstanding — caller эмитит `GroupMemberInviteFailed`.
#[derive(Debug, Clone)]
pub struct OutstandingExpired {
    pub group_id: Vec<u8>,
    pub target_cred: Vec<u8>,
    /// Что именно истекло: Welcome или Commit. Commit смены роли
    /// едет как [`FanoutKind::Commit`] и по истечении неотличим от commit'а
    /// Add/Remove.
    pub kind: FanoutKind,
}

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`: commit, который сейчас не ложится, но
/// может лечь позже: epoch commit'а больше нашего — мы пропустили
/// предыдущий commit, а MLS-цепочка линейна. (отказ гейта больше
/// не восстановим — роль актора читается из того же состояния, что у всех.)
///
/// Актор хранится вместе с байтами: гейт [`GroupRegistry::apply_commit_for_group`]
/// решает по паре (actor, commit), и при повторе она обязана быть той же.
#[derive(Debug, Clone)]
struct DeferredCommit {
    commit_bytes: Vec<u8>,
    actor_dest: [u8; ADDRESS_LEN],
    actor_identity: [u8; ADDRESS_LEN],
    actor_sign_pub: [u8; ED25519_PUB_LEN],
    /// Epoch commit'а из публичной шапки, снятая один раз на входе
    /// в очередь. Это ключ квоты [`DEFERRED_COMMITS_PER_EPOCH_MAX`], и он
    /// неподделываем в том смысле, который тут нужен: подделать МОЖНО, но
    /// подделанная эпоха уводит запись в чужую корзину, а не в корзину
    /// честного звена.
    epoch: u64,
    /// When the entry took its slot. Set once on entry and never
    /// refreshed — a re-send of the same bytes is deduplicated, so holding a
    /// slot longer than [`DEFERRED_COMMIT_HOLD_MS`] costs a new string.
    deferred_at_ms: i64,
}

/// Есть ли в очереди место под запись на эпохе `epoch`. Два капа, и
/// каждый сторожит свою пару: [`DEFERRED_COMMITS_PER_GROUP_MAX`] — память и
/// crypto-работу на пакет, [`DEFERRED_COMMITS_PER_EPOCH_MAX`] — то, что залп
/// на одной эпохе не должен тратить слоты чужих эпох.
///
/// Чистая функция над очередью: правило проверяемо без MLS-сцены
/// (`the_quota_is_per_epoch_and_a_full_epoch_leaves_the_others_open`).
fn has_room_for(queue: &VecDeque<DeferredCommit>, epoch: u64) -> bool {
    queue.len() < DEFERRED_COMMITS_PER_GROUP_MAX
        && queue.iter().filter(|d| d.epoch == epoch).count() < DEFERRED_COMMITS_PER_EPOCH_MAX
}

/// Освободить место под запись на эпохе `epoch`, если его нет.
/// Полная корзина эпохи отказывает, как и прежде. Полная ОЧЕРЕДЬ уступает
/// только записи строго ниже самой дальней: выбывает самая дальняя.
///
/// Цепочка MLS линейна, поэтому нижнее звено нужно раньше верхнего, и
/// верхнее без него не применится никогда. Без этого залп, разложенный по
/// `DEFERRED_COMMITS_PER_GROUP_MAX / DEFERRED_COMMITS_PER_EPOCH_MAX` эпохам
/// выше жертвиной ДО честной цепочки, запирал очередь целиком
/// (`sybil_entries_spread_across_epochs_…`: Carol 8 → 8, звеньев вошло 0).
///
/// Цена (рассуждение, `UNCONFIRMED`): цепочка длиннее
/// `DEFERRED_COMMITS_PER_GROUP_MAX / DEFERRED_COMMITS_PER_EPOCH_MAX` звеньев,
/// пришедшая первой, может потерять верхние звенья под записями атакующего в
/// её же корзинах; вернуть их может только повтор fan-out'а после размотки
/// нижних.
///
/// A cap that still refuses yields to time — an entry that has held
/// its slot for [`DEFERRED_COMMIT_HOLD_MS`] gives it up, the oldest first. A
/// full bucket yields only its own entries, so a stale bucket never spends a
/// slot of another epoch; a full queue yields any.
fn make_room_for(queue: &mut VecDeque<DeferredCommit>, epoch: u64, now_ms: i64) -> bool {
    if has_room_for(queue, epoch) {
        return true;
    }
    if queue.iter().filter(|d| d.epoch == epoch).count() >= DEFERRED_COMMITS_PER_EPOCH_MAX {
        return yield_held_past_window(queue, now_ms, |d| d.epoch == epoch);
    }
    let Some((farthest, farthest_epoch)) = queue
        .iter()
        .enumerate()
        .max_by_key(|(_, d)| d.epoch)
        .map(|(i, d)| (i, d.epoch))
    else {
        return false;
    };
    if farthest_epoch <= epoch {
        return yield_held_past_window(queue, now_ms, |_| true);
    }
    queue.remove(farthest);
    true
}

/// Drop the oldest entry among `in_scope` that has held its slot for
/// at least [`DEFERRED_COMMIT_HOLD_MS`]. `false` — every such entry is still
/// inside its window, and the newcomer is refused as before.
fn yield_held_past_window(
    queue: &mut VecDeque<DeferredCommit>,
    now_ms: i64,
    in_scope: impl Fn(&DeferredCommit) -> bool,
) -> bool {
    let Some(oldest) = queue
        .iter()
        .enumerate()
        .filter(|(_, d)| {
            in_scope(d) && now_ms.saturating_sub(d.deferred_at_ms) >= DEFERRED_COMMIT_HOLD_MS
        })
        .min_by_key(|(_, d)| d.deferred_at_ms)
        .map(|(i, _)| i)
    else {
        return false;
    };
    queue.remove(oldest);
    true
}

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`: исход одной попытки применить commit.
/// Отделён от `Option<HandleCommitOut>` тем, что различает «мусор/не наша
/// группа» (`Dropped`, забыть) и «сейчас не ложится» (`Deferred`, отложить).
/// До этой развилки оба исхода были одним `Ok(None)`, и именно слипание
/// делало отставание невосстановимым.
enum CommitStep {
    Applied(HandleCommitOut),
    /// The commit's epoch is above ours: a link of the chain is missing.
    Deferred(Vec<u8>),
    /// TASK-259: the commit's epoch is below ours, which is the second
    /// field: this node is past it.
    Past(Vec<u8>, u64),
    Dropped,
}

#[derive(Debug, Clone)]
struct BufferedAppMsg {
    ciphertext: Vec<u8>,
    /// Source hash из enclosing LXMF (для диагностики/логов; не для
    /// crypto-decisions).
    sender_hint: [u8; ADDRESS_LEN],
    buffered_at_ms: i64,
}

/// Содержимое flush'а — caller (node_loop) перепрогоняет каждый ct
/// через `session.decrypt` повторно, и на success эмитит
/// `GroupMessageReceived`. Failure при повторе ⇒ silent drop (или старый
/// epoch, или garbage, или forge).
#[derive(Debug, Clone)]
pub struct BufferedAppMsgOut {
    pub ciphertext: Vec<u8>,
    pub sender_hint: [u8; ADDRESS_LEN],
}

/// GROUP-FS F6 S2: результат обработки incoming `min:mls_commit`. На
/// success caller'у достаточно `group_id` (опционально new_epoch для
/// event-эмита). `None` ⇒ unknown group (silent drop, не для нас или
/// stale).
#[derive(Debug, Clone)]
pub struct HandleCommitOut {
    pub group_id: Vec<u8>,
    /// Новая epoch'а группы после `apply_commit`. UI может показать
    /// «состав группы обновлён», но в F6 S2 это эмитится event'ом и
    /// тратится только на лог/диагностику.
    pub new_epoch: u64,
    /// Every dest whose role `F` computes differently after the
    /// commit (and the deferred commits it unlocked) than before, with its
    /// new role. The caller emits `GroupRoleChanged` for each.
    pub role_changes: Vec<([u8; ADDRESS_LEN], Role)>,
    /// A commit from someone other than the inviter confirmed the
    /// group for the first time. The caller emits `GroupLivenessConfirmed`.
    pub vouched: bool,
}

/// The dests whose role differs between two
/// [`GroupEntry::role_holders`] readings, with the role `post` gives them.
fn role_diff(
    pre: &BTreeMap<[u8; ADDRESS_LEN], Role>,
    post: &BTreeMap<[u8; ADDRESS_LEN], Role>,
) -> Vec<([u8; ADDRESS_LEN], Role)> {
    let dests: BTreeSet<&[u8; ADDRESS_LEN]> = pre.keys().chain(post.keys()).collect();
    dests
        .into_iter()
        .filter_map(|dest| {
            let before = pre.get(dest).copied().unwrap_or(Role::Member);
            let after = post.get(dest).copied().unwrap_or(Role::Member);
            (before != after).then_some((*dest, after))
        })
        .collect()
}

/// Результат обработки incoming `min:mls_welcome`. На success — caller
/// эмитит `NodeEvent::GroupCreated{group_id, members=…, previous_membership}`.
///
/// `previous_membership` (F11-S1): значение sticky-флага из `mls_groups`
/// после save_cas. `true` ⇒ rejoin (мы ранее покидали эту группу через
/// leave/remove и теперь Welcome возвращает нас); `false` ⇒ fresh-join.
/// Используется UI для разделителя «новые сообщения с [welcome arrival ts]».
#[derive(Debug, Clone)]
pub struct HandleWelcomeOut {
    pub group_id: Vec<u8>,
    pub previous_membership: bool,
}

struct GroupEntry {
    session: Session,
    /// `credential.serialized_content()` для save_cas. Запоминаем при
    /// создании/join'е, чтобы не peek'ать внутрь session.
    credential_pk: Vec<u8>,
    /// Monotonic CAS counter из `mls_groups.version` — защита от rollback.
    persisted_version: u64,
    /// GROUP-FS F8 S1: per-group map `dest_hash → MLS credential bytes`.
    /// Три источника, все проверяемые: `handle_kp_response` (кого пригласили
    /// сами), owner binding из Welcome'а (пара owner'а) и
    /// [`GroupRegistry::learn_member_credentials`] на join'е — состав дерева,
    /// разрешённый announce-проверенным `path_table`
    /// (`GROUP-ROSTER-NEVER-REACHES-JOINERS`). Невидимыми остаются лишь те,
    /// кто ещё ни разу не анонсировался; учить пару у отправителя пакета
    /// нельзя — пересыльщик чужого commit'а привязал бы credential автора к
    /// своему адресу.
    /// Persisted в sealed blob вместе с `session.snapshot()` через
    /// [`encode_entry_blob`] (внутренний контракт sealed-blob'а — НЕ
    /// SQL миграция).
    dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    /// GROUP-FS F9: sticky `previous_membership`-флаг (in-memory зеркало
    /// `mls_groups.previous_membership`). При rejoin handle_welcome
    /// читает существующий row → если был tombstone (prev=true) → новая
    /// активная entry наследует флаг (sticky-семантика). Все save_cas
    /// сайты передают это поле в store, что предотвращает молчаливый
    /// reset через UPSERT.
    previous_membership: bool,
    /// GROUP-FS F10 S1 / S6c: admin-block — dest_hash LXMF-адреса, kp_req'ы
    /// и попытки add_member которых owner/admin молча отбрасывают. **S6c:**
    /// per-target LWW-регистр `(blocked, ts)`
    /// — больше НЕ per-node-local: signed `min:member_block` синхронизирует
    /// между узлами + конвергенция по подписанному ts (как S6a role_change).
    /// `(true, ts)` = заблокирован, `(false, ts)` = tombstone unblock. Persisted
    /// в blob V6; legacy V1-V5 мигрируют через [`migrate_blocked_set`].
    blocked: BlockTable,
    /// SEC-1 P1: LXMF dest_hash создателя группы (owner).
    ///
    /// `Some` для свежих entry, созданных через `create_group`/`handle_welcome`
    /// после SEC-1 P1; источник:
    /// - owner-сторона: `my_lxmf_dest_hash(me)` при `create_group`;
    /// - welcomed member: `source_hash` пришедшего `min:mls_welcome`
    ///   (отправитель welcome'а = только owner в текущей модели F4/F6,
    ///   forge-protection SEC-5 strip verified до handler'а).
    ///
    /// `None` для legacy entry'ев, прочитанных из V1/V2-blob'а (см.
    /// [`decode_entry_blob`]). Mls_kicked-handler в `node.rs` (F9 S3)
    /// **fail-closed** при `None` — drop'ает kicked-hint вместо
    /// небезопасного fall-back на «любой verified member».
    owner_dest_hash: Option<[u8; ADDRESS_LEN]>,
    /// GROUP-ROLES S1: открытость группы (invite-право Member). Дефолт
    /// `Closed` (текущее поведение invite owner-driven). Флип open↔closed —
    /// будущий слайс (open question §8 дизайн-дока). Persisted в blob V4.
    openness: Openness,
    /// The inviter's credential while nobody else has confirmed the
    /// epoch we joined at. A newcomer invited by a dishonest inviter can sit
    /// in a fork only the inviter shares; a group message or commit from
    /// any other leaf proves the group is alive and clears this for good.
    /// No timer: silence for days is normal in an offline mesh. `None` for
    /// the creator, for a join into a group of two, and once cleared.
    /// Persisted in blob V9.
    sole_voucher: Option<Vec<u8>>,
    /// TASK-252: RAM holds state the row does not, because a locked store
    /// refused the write. [`GroupRegistry::persist_unsaved`] writes it at
    /// unlock.
    unsaved: bool,
    /// TASK-252: joined on a locked store, so the row this group may have
    /// had before (a tombstone from an earlier leave) is not read yet. The
    /// first save reads it for the CAS version and the sticky
    /// `previous_membership`.
    prior_unread: bool,
    /// TASK-252: the unsaved state has changed since its last journal row
    /// (or has none). [`GroupRegistry::journal_unsaved`] seals it to the
    /// spool, so a process death before unlock does not lose it.
    unjournaled: bool,
    /// The spool row holding this entry's journal. The next save that lands
    /// removes it, and so does a newer journal row.
    journal_row: Option<i64>,
}

/// The node role `F` gives a key or a dest.
fn node_role(role: EffectiveRole) -> Role {
    match role {
        EffectiveRole::Owner => Role::Owner,
        EffectiveRole::Admin => Role::Admin,
        EffectiveRole::Member => Role::Member,
    }
}

impl GroupEntry {
    /// Роль владельца адреса в этой группе: owner-pin → `F` над состоянием
    /// группы → дефолт `Member` (неизвестный ⇒ непривилегированный,
    /// fail-closed).
    ///
    /// **Единственный носитель правила.** Публичный
    /// [`GroupRegistry::role_of`] — тонкая обёртка над ним; все
    /// авторизационные сайты зовут этот метод напрямую.
    ///
    /// Ключа два, потому что `owner_dest_hash` смешанной семантики: на
    /// create-стороне туда лёг LXMF dest, на welcome-стороне — identity_hash
    /// пришедшего `min:mls_welcome`. Вызов с одним и тем же значением дважды
    /// = одноключевая семантика (так и делает обёртка).
    ///
    /// Every node computes the same answer from the same epoch —
    /// there is no local table left to disagree.
    fn effective_role(&self, dest: &[u8; ADDRESS_LEN], identity: &[u8; ADDRESS_LEN]) -> Role {
        if self.owner_pin_matches(dest, identity) {
            return Role::Owner;
        }
        self.session
            .group_roles()
            .map(|roles| node_role(roles.role_of_dest(dest)))
            .unwrap_or(Role::Member)
    }

    /// The role `F` gives a leaf signature key. Outside an owned
    /// group only the binding's key is an owner.
    fn role_of_key(&self, key: &[u8]) -> Role {
        let Ok(key) = SigningKey::try_from(key) else {
            return Role::Member;
        };
        match self.session.group_roles() {
            Some(roles) => node_role(roles.role_of_key(&key)),
            None if self
                .session
                .owner_binding()
                .is_some_and(|binding| binding.sign_pub == key) =>
            {
                Role::Owner
            }
            None => Role::Member,
        }
    }

    /// Every dest `F` names with a role above `Member`. The diff of
    /// two of these is what `GroupRoleChanged` reports.
    fn role_holders(&self) -> BTreeMap<[u8; ADDRESS_LEN], Role> {
        let Some(roles) = self.session.group_roles() else {
            return BTreeMap::new();
        };
        let mut holders = BTreeMap::new();
        for entry in roles.admins() {
            holders.insert(entry.subject_dest, Role::Admin);
        }
        for entry in roles.co_owners() {
            holders.insert(entry.subject_dest, Role::Owner);
        }
        if let Some(dest) = roles.root().and_then(|root| roles.dest_of_key(&root)) {
            holders.insert(dest, Role::Owner);
        }
        holders
    }

    /// Whether `dest`/`identity` names the binding owner (owner-pin, mixed
    /// LXMF-dest / identity-hash semantics — see [`Self::effective_role`]).
    /// `GROUP-OWNERSHIP-CONTINUITY` U-CO4: distinguishes the cryptographic
    /// root from a co-owner, who also reads `Role::Owner` but is not this.
    fn owner_pin_matches(&self, dest: &[u8; ADDRESS_LEN], identity: &[u8; ADDRESS_LEN]) -> bool {
        self.owner_dest_hash == Some(*dest) || self.owner_dest_hash == Some(*identity)
    }

    /// `GroupCtx` этой группы. `kind` — `Group`: в blob он не хранится, а
    /// channel-семантика на эти действия не влияет (см. [`can`]).
    fn ctx(&self) -> GroupCtx {
        GroupCtx {
            openness: self.openness,
            kind: GroupKind::Group,
        }
    }

    /// We hold the key the owner binding names.
    fn is_binding_owner(&self) -> bool {
        self.session
            .owner_binding()
            .is_some_and(|binding| binding.sign_pub.as_slice() == self.credential_pk.as_slice())
    }

    /// The role our own Add is authorized with by members and the newcomer:
    /// what `F` gives our key.
    fn own_invite_role(&self) -> Role {
        self.role_of_key(&self.credential_pk)
    }
}

/// Saves `entry` at its current epoch with the CAS version it holds.
fn persist_entry(
    entry: &mut GroupEntry,
    group_id: &[u8],
    store: &mut min_store::Store,
) -> Result<(), GroupRegistryError> {
    let epoch = entry.session.current_epoch();
    entry.save(group_id, store, epoch)
}

impl GroupEntry {
    /// Saves the entry at `epoch` with the CAS version it holds.
    ///
    /// TASK-252: a locked store is not an error. RAM stays authoritative,
    /// the entry is marked [`Self::unsaved`], and the node writes it at
    /// unlock. Any other store error is returned as before.
    fn save(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
        epoch: u64,
    ) -> Result<(), GroupRegistryError> {
        if self.prior_unread {
            match store.mls_group_load(group_id) {
                Ok(prior) => {
                    if let Some(row) = prior {
                        self.persisted_version = row.version;
                        self.previous_membership |= row.previous_membership;
                    }
                    self.prior_unread = false;
                }
                Err(min_store::StoreError::Locked) => {
                    self.unsaved = true;
                    self.unjournaled = true;
                    return Ok(());
                }
                Err(e) => return Err(GroupRegistryError::Store(format!("mls_group_load: {e}"))),
            }
        }
        let blob = self.entry_blob()?;
        match store.mls_group_save_cas(
            group_id,
            &self.credential_pk,
            &blob,
            epoch,
            self.previous_membership,
            self.persisted_version,
        ) {
            Ok(version) => {
                self.persisted_version = version;
                self.unsaved = false;
                self.unjournaled = false;
                self.drop_journal_row(store);
                Ok(())
            }
            Err(min_store::StoreError::Locked) => {
                self.unsaved = true;
                self.unjournaled = true;
                Ok(())
            }
            Err(e) => Err(GroupRegistryError::Store(format!(
                "mls_group_save_cas: {e}"
            ))),
        }
    }

    /// The sealed-blob contents of this entry: the session snapshot and the
    /// node-side maps.
    fn entry_blob(&self) -> Result<Vec<u8>, GroupRegistryError> {
        let session_blob = self.session.snapshot()?;
        Ok(encode_entry_blob(
            &session_blob,
            &self.dest_hash_map,
            &self.blocked,
            self.owner_dest_hash,
            self.openness,
            self.sole_voucher.as_deref(),
        ))
    }

    /// Remove this entry's journal row, if it has one. A row left behind is
    /// harmless: the next start finds its base moved and drops it.
    fn drop_journal_row(&mut self, store: &min_store::Store) {
        if let Some(id) = self.journal_row.take() {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "GROUP journal: spool_delete failed");
            }
        }
    }

    /// TASK-252: seal the unsaved state to the spool and replace the
    /// previous journal row with it.
    fn journal(
        &mut self,
        group_id: &[u8],
        store: &min_store::Store,
        me: &PrivateIdentity,
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let rec = crate::spool::GroupStateSpoolRecord {
            group_id: group_id.to_vec(),
            credential_pk: self.credential_pk.clone(),
            blob: self.entry_blob()?,
            epoch: self.session.current_epoch(),
            base_version: self.persisted_version,
            previous_membership: self.previous_membership,
            prior_unread: self.prior_unread,
        };
        let sealed = crate::spool::seal_group_state_to_self(me, &rec)
            .map_err(|e| GroupRegistryError::Store(format!("journal seal: {e}")))?;
        let id = store
            .spool_append(&sealed, now_ms)
            .map_err(|e| GroupRegistryError::Store(format!("journal spool_append: {e}")))?;
        self.drop_journal_row(store);
        self.journal_row = Some(id);
        self.unjournaled = false;
        Ok(())
    }
}

/// Why the gate refused. The variants are the rows of the refusal
/// table of design `GROUP-ROLE-CERTS-V2`.
///
/// Every row is final. The role is a function of the state the
/// commit applies to (§6.4), so no knowledge the node can receive later turns
/// a refusal into an admission, and a refused commit is dropped, not queued.
/// A leaf carrying a forbidden extension (V0) never reaches the gate —
/// `require_commit_leaves_valid` fails `apply_commit_gated` with its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitRefusal {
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
fn authorize_commit(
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
    // Add ⇒ актору нужен Invite (учитывает Openness через ctx).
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
    // Remove чужого ⇒ Kick с иерархией против роли цели.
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

/// Локальный актор — это всегда `me`, и оба его ключа выводятся здесь, а не
/// принимаются параметром: передать «свой» хеш можно двумя разными способами
/// (LXMF dest и identity_hash), и вызывающий, ошибившись, тихо получил бы
/// `Member` вместо `Owner`. См. [`GroupRegistry::role_of`].
fn my_role_keys(me: &PrivateIdentity) -> ([u8; ADDRESS_LEN], [u8; ADDRESS_LEN]) {
    (my_lxmf_dest_hash_for_owner(me), me.public().hash())
}

/// `KP-REQ-NO-RATE-LIMIT`: KeyPackage, уже выданный конкретному источнику.
/// Хранится ровно ради того, чтобы повтор его запроса не чеканил новый —
/// см. [`GroupRegistry::handle_kp_request`].
#[derive(Clone)]
struct IssuedKeyPackage {
    /// Сериализованная публичная часть — ровно те байты, что уже уехали.
    bytes: Vec<u8>,
    /// Когда выдан. TTL = `PENDING_INVITE_TTL_MS`.
    minted_at_ms: i64,
}

/// F8 S1: результат `remove_member`. Caller (`node_loop`) fan-out'ит
/// `commit_bytes` каждому `fanout_targets` через path_table.
#[derive(Debug, Clone)]
pub struct RemoveOutcome {
    /// MLS Commit (Remove внутри) — рассылается оставшимся членам.
    pub commit_bytes: Vec<u8>,
    /// Credentials оставшихся членов (после remove, excluding self) —
    /// fan-out targets. Path resolution через path_table в node.rs.
    pub fanout_targets: Vec<Vec<u8>>,
    /// Epoch группы после remove (merge_pending_commit инкрементирует).
    pub new_epoch: u64,
    /// Credential удалённого члена (для логов/диагностики).
    pub removed_credential: Vec<u8>,
    /// dest_hash удалённого члена (передаётся обратно в
    /// `NodeEvent::GroupMemberRemoved`).
    pub removed_dest_hash: [u8; ADDRESS_LEN],
    /// Чьи роли сменил commit: удалённый со-владелец уводит выданных им
    /// админов (каскад cleanup'а).
    pub role_changes: Vec<([u8; ADDRESS_LEN], Role)>,
}

/// F8 S2: результат `leave_group`. Caller (`node_loop`) шлёт `min:mls_left`
/// каждому `fanout_targets` через path_table (best-effort UI hint).
#[derive(Debug, Clone)]
pub struct LeaveOutcome {
    /// Credentials оставшихся членов (excluding self) на момент leave —
    /// fan-out targets. Path resolution через path_table в node.rs.
    pub fanout_targets: Vec<Vec<u8>>,
    /// Held catch-ups of the group, dropped with it.
    pub held_catchups: usize,
}

/// Результат [`GroupRegistry::change_role`]. Caller fan-out'ит
/// `commit_bytes` каждому из `fanout_targets`, как Commit удаления.
#[derive(Debug, Clone)]
pub struct RoleChangeOutcome {
    /// GroupContextExtensions Commit с новым реестром ролей.
    pub commit_bytes: Vec<u8>,
    /// Credentials остальных членов (excluding self).
    pub fanout_targets: Vec<Vec<u8>>,
    /// Epoch группы после commit'а.
    pub new_epoch: u64,
    /// Чьи роли сменил commit (включая каскад админов снятого со-владельца).
    pub role_changes: Vec<([u8; ADDRESS_LEN], Role)>,
}

/// GROUP-ROLES S6c: причина fail-closed-дропа admin-block-действия.
/// Возвращается [`GroupRegistry::apply_member_block`]; node.rs логирует и
/// дропает (warn). Все варианты ⇒ block НЕ применён и НЕ заперсищен.
#[derive(Debug)]
pub enum MemberBlockReject {
    /// `group_id` неизвестен локально (мы не члены).
    UnknownGroup,
    /// Актор (роль по `F`, дефолт Member) не вправе блокировать
    /// `target` при данной иерархии (`can(actor, Kick, target)` = `false`).
    NotAuthorized,
    /// CAS-persist blob V6 не удался (версия разъехалась / store-ошибка).
    Persist(String),
}

/// F8 S1: magic+v1 prefix для sealed entry blob (session snapshot +
/// dest_hash_map). V1 layout: `MAGIC(10) | n_map(u32 BE) | map_entries |
/// session_len(u32 BE) | session_blob`. Сохраняем для backward-compat
/// чтения дев-state'ов F8-эпохи; новые encode'ы пишут V2 ([`ENTRY_BLOB_MAGIC_V2`]).
const ENTRY_BLOB_MAGIC_V1: &[u8] = b"min-ge-v1\0";

/// GROUP-FS F10 S1: V2 формат с добавлением `blocked` списка.
/// V2 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | session_len(u32) | session_blob`. Tombstone
/// blob (`b""`) валиден в обеих версиях (decoder возвращает empty session).
const ENTRY_BLOB_MAGIC_V2: &[u8] = b"min-ge-v2\0";

/// SEC-1 P1: V3 формат с добавлением `owner_dest_hash` (LXMF dest_hash
/// создателя группы) для production-grade проверки `min:mls_kicked`
/// («отправитель обязан быть owner'ом»).
///
/// V3 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | session_len(u32) | session_blob`.
///
/// `owner_present` — флаг `Option<[u8; ADDRESS_LEN]>`-семантики: 0 = None (нет
/// owner-сведений, legacy/unknown), 1 = Some. Tombstone blob (`b""`)
/// валиден во всех версиях (decoder возвращает empty session).
const ENTRY_BLOB_MAGIC_V3: &[u8] = b"min-ge-v3\0";

/// GROUP-ROLES S1: V4 формат с добавлением `openness` + `role_table`
/// (Owner/Admin/Member per-member).
///
/// V4 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | openness(u8) | n_roles(u32) |
/// role_entries([u8; ADDRESS_LEN]+role(u8))* | session_len(u32) | session_blob`.
///
/// `openness`: 0=Closed, 1=Open. `role(u8)`: 0=Owner/1=Admin/2=Member
/// ([`Role::to_u8`]). Неизвестный role-байт ⇒ запись пропускается (fail-open
/// до Member на следующем `role_change`; decode не падает — forward-compat
/// под зарезервированные 3/4). Tombstone blob (`b""`) валиден во всех версиях.
const ENTRY_BLOB_MAGIC_V4: &[u8] = b"min-ge-v4\0";

/// GROUP-ROLES S6a: V5 формат — role entry расширен LWW-токеном `ts` (f64
/// LXMF-timestamp, 8 байт `to_bits` LE) после role-байта.
///
/// V5 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | openness(u8) | n_roles(u32) |
/// role_entries([u8; ADDRESS_LEN] + role(u8) + ts_bits(u64 LE))* | session_len(u32) |
/// session_blob`.
///
/// Отличие от V4 — только +8 байт `ts` на role-запись (25 vs 17). V4-blob'ы
/// читаются legacy-веткой [`decode_entry_blob`] с `ts=0.0`. Tombstone (`b""`)
/// валиден во всех версиях.
const ENTRY_BLOB_MAGIC_V5: &[u8] = b"min-ge-v5\0";

/// GROUP-ROLES S6c: V6 формат — blocked-секция расширена per-target LWW
/// `(blocked, ts)`. Запись = `dest_hash[ADDRESS_LEN] +
/// blocked(u8 0/1) + ts_bits(u64 LE)` = `ENTRY_TABLE_REC_LEN` (vs только dest_hash в V1-V5).
///
/// V6 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN] + blocked(u8) + ts_bits(u64 LE))* | owner_present(u8)
/// | [owner_dest_hash([u8; ADDRESS_LEN]) if owner_present==1] | openness(u8) |
/// n_roles(u32) | role_entries([u8; ADDRESS_LEN] + role(u8) + ts_bits(u64 LE))* |
/// session_len(u32) | session_blob`.
///
/// Отличие от V5 — только blocked-запись 25 vs 16 байт. V5-blob'ы читаются
/// legacy-веткой [`decode_entry_blob`] с миграцией `(true, 0.0)`. Tombstone
/// (`b""`) валиден во всех версиях.
const ENTRY_BLOB_MAGIC_V6: &[u8] = b"min-ge-v6\0";

/// Length of the role certificate a V7 blob may carry. The format left with
/// C4; the persisted layout still has to be read past it.
const V7_ROLE_CERT_LEN: usize = 106;

/// M2: V7 appends the certificate state after the role table.
///
/// V7 layout: the V6 layout up to the role entries, then `own_present(u8) |
/// [own certificate (V7_ROLE_CERT_LEN) if own_present==1] | n_pending(u32) |
/// pending_entries([u8; ADDRESS_LEN])* | session_len(u32) | session_blob`.
/// Read by skipping the certificate state: roles are read off the group
/// state now, so nothing is left to put it in.
const ENTRY_BLOB_MAGIC_V7: &[u8] = b"min-ge-v7\0";

/// V8 drops the role table and the certificate state — roles are
/// a function of the group state the session blob carries.
///
/// V8 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN] + blocked(u8) + ts_bits(u64 LE))* |
/// owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN]) if owner_present==1]
/// | openness(u8) | session_len(u32) | session_blob`. V1-V7 blobs decode with
/// their roles and certificates discarded.
const ENTRY_BLOB_MAGIC_V8: &[u8] = b"min-ge-v8\0";

/// V9 is V8 plus the sole voucher right after openness:
/// `voucher_present(u8) | [voucher_len(u32) | voucher] if voucher_present==1`.
const ENTRY_BLOB_MAGIC_V9: &[u8] = b"min-ge-v9\0";

// The V6 through V9 layouts share one decoder branch that skips the magic
// by the V6 length.
const _: () = assert!(
    ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V7.len()
        && ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V8.len()
        && ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V9.len()
);

/// Steps over `count` legacy role entries of `rec_len` bytes each.
fn skip_role_entries(
    blob: &[u8],
    p: usize,
    count: usize,
    rec_len: usize,
    version: &str,
) -> Result<usize, GroupRegistryError> {
    count
        .checked_mul(rec_len)
        .and_then(|len| p.checked_add(len))
        .filter(|end| *end <= blob.len())
        .ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob {version}: truncated role entry"
            ))
        })
}

/// Steps over the V7 certificate state.
fn skip_cert_state(blob: &[u8], mut p: usize) -> Result<usize, GroupRegistryError> {
    let truncated = |what: &str| {
        GroupRegistryError::Registry(format!("decode_entry_blob v7: truncated {what}"))
    };
    let own_present = *blob.get(p).ok_or_else(|| truncated("own_present"))?;
    p += 1;
    match own_present {
        0 => {}
        1 => p += V7_ROLE_CERT_LEN,
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "decode_entry_blob v7: bad own_present flag {other}"
            )));
        }
    }
    let count_bytes = blob.get(p..p + 4).ok_or_else(|| truncated("n_pending"))?;
    let count = u32::from_be_bytes(count_bytes.try_into().expect("four bytes")) as usize;
    p += 4;
    count
        .checked_mul(ADDRESS_LEN)
        .and_then(|len| p.checked_add(len))
        .filter(|end| *end <= blob.len())
        .ok_or_else(|| truncated("pending entry"))
}

fn encode_entry_blob(
    session_blob: &[u8],
    map: &HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    blocked: &BlockTable,
    owner_dest_hash: Option<[u8; ADDRESS_LEN]>,
    openness: Openness,
    sole_voucher: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        ENTRY_BLOB_MAGIC_V9.len()
            + 4
            + map.len() * 64
            + 4
            + blocked.len() * ENTRY_TABLE_REC_LEN
            + 1
            + ADDRESS_LEN
            + 1
            + 1
            + 4
            + sole_voucher.map_or(0, <[u8]>::len)
            + 4
            + session_blob.len(),
    );
    out.extend_from_slice(ENTRY_BLOB_MAGIC_V9);
    let n = u32::try_from(map.len()).expect("map.len fits u32 (group bounded)");
    out.extend_from_slice(&n.to_be_bytes());
    // Детерминированный порядок (test-stability + reproducible blob): sort
    // by dest_hash. Map сам по себе HashMap — порядок iter варьируется.
    let mut items: Vec<(&[u8; ADDRESS_LEN], &Vec<u8>)> = map.iter().collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    for (dh, cred) in items {
        out.extend_from_slice(dh.as_slice());
        let cl = u32::try_from(cred.len()).expect("credential bytes fit u32");
        out.extend_from_slice(&cl.to_be_bytes());
        out.extend_from_slice(cred);
    }
    // F10 S1 / S6c: blocked LWW-регистр (BTreeMap ⇒ детерминированный
    // итератор). Каждая запись `ENTRY_TABLE_REC_LEN`: dest_hash + blocked(u8 0/1) +
    // ts_bits(u64 LE).
    let nb = u32::try_from(blocked.len()).expect("blocked.len fits u32");
    out.extend_from_slice(&nb.to_be_bytes());
    for (dh, (blk, ts)) in blocked {
        out.extend_from_slice(dh.as_slice());
        out.push(u8::from(*blk));
        out.extend_from_slice(&ts.to_bits().to_le_bytes());
    }
    // SEC-1 P1: owner_dest_hash (V3+).
    match owner_dest_hash {
        Some(owner) => {
            out.push(1u8);
            out.extend_from_slice(&owner);
        }
        None => {
            out.push(0u8);
        }
    }
    // GROUP-ROLES S1 (V4): openness. V8: no role table after it.
    out.push(openness.to_u8());
    // V9: the sole voucher.
    match sole_voucher {
        Some(voucher) => {
            out.push(1u8);
            let vl = u32::try_from(voucher.len()).expect("credential bytes fit u32");
            out.extend_from_slice(&vl.to_be_bytes());
            out.extend_from_slice(voucher);
        }
        None => out.push(0u8),
    }
    let sl = u32::try_from(session_blob.len()).expect("session blob fits u32");
    out.extend_from_slice(&sl.to_be_bytes());
    out.extend_from_slice(session_blob);
    out
}

/// F8 S1 (F10 S1 расширен, SEC-1 P1): тип результата [`decode_entry_blob`] —
/// (session-blob, dest_hash→credential, blocked, owner_dest_hash). Алиас
/// вынесен из сигнатуры, чтобы удовлетворить `clippy::type_complexity`.
type DecodedEntryBlob = (
    Vec<u8>,
    HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    BlockTable,
    Option<[u8; ADDRESS_LEN]>,
    Openness,
    Option<Vec<u8>>,
);

/// Зеркало [`encode_entry_blob`]. Используется production restart-restore
/// (см. [`GroupRegistry::restore_from_store`]) — на startup'е читаем sealed
/// blob из `mls_groups`, декодируем `(session_blob, dest_hash_map, blocked)`,
/// `Session::from_snapshot` восстанавливает MLS-state, перевязываем в
/// активный [`GroupEntry`].
fn decode_entry_blob(blob: &[u8]) -> Result<DecodedEntryBlob, GroupRegistryError> {
    let read_u32 = |buf: &[u8], pos: usize| -> Result<u32, GroupRegistryError> {
        if buf.len() < pos + 4 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob: truncated u32".into(),
            ));
        }
        Ok(u32::from_be_bytes([
            buf[pos],
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
        ]))
    };

    // V6 (current, GROUP-ROLES S6c): V5 + blocked LWW-регистр (25-байт запись:
    // dest_hash + blocked(u8 0/1) + ts_bits(u64 LE)).
    // M2: V7 is V6 plus the certificate state before the session blob.
    // V8 is V6 without the role table.
    let v7 = blob.starts_with(ENTRY_BLOB_MAGIC_V7);
    // V9 is V8 plus the sole voucher.
    let v9 = blob.starts_with(ENTRY_BLOB_MAGIC_V9);
    let v8 = v9 || blob.starts_with(ENTRY_BLOB_MAGIC_V8);
    if v7 || v8 || blob.starts_with(ENTRY_BLOB_MAGIC_V6) {
        let mut p = ENTRY_BLOB_MAGIC_V6.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BlockTable::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN + 1 + 8 {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated blocked entry".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let blk = blob[p] != 0;
            p += 1;
            let mut ts_bytes = [0u8; 8];
            ts_bytes.copy_from_slice(&blob[p..p + 8]);
            p += 8;
            let ts = f64::from_bits(u64::from_le_bytes(ts_bytes));
            // NaN/Inf не из валидного encode; защитно → 0.0 (oldest).
            let ts = if ts.is_finite() { ts } else { 0.0 };
            blocked.insert(dh, (blk, ts));
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v6-v8: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v6-v8: bad owner_present flag {other}"
                )));
            }
        };
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v6-v8: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        let mut sole_voucher = None;
        if v9 {
            let present = *blob.get(p).ok_or_else(|| {
                GroupRegistryError::Registry(
                    "decode_entry_blob v9: truncated voucher_present".into(),
                )
            })?;
            p += 1;
            match present {
                0 => {}
                1 => {
                    let vl = read_u32(blob, p)? as usize;
                    p += 4;
                    let voucher = blob.get(p..p.saturating_add(vl)).ok_or_else(|| {
                        GroupRegistryError::Registry(
                            "decode_entry_blob v9: truncated voucher".into(),
                        )
                    })?;
                    sole_voucher = Some(voucher.to_vec());
                    p += vl;
                }
                other => {
                    return Err(GroupRegistryError::Registry(format!(
                        "decode_entry_blob v9: bad voucher_present flag {other}"
                    )));
                }
            }
        }
        if !v8 {
            let nr = read_u32(blob, p)? as usize;
            p = skip_role_entries(blob, p + 4, nr, ENTRY_TABLE_REC_LEN, "v6/v7")?;
        }
        if v7 {
            p = skip_cert_state(blob, p)?;
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        return Ok((session_blob, map, blocked, owner, openness, sole_voucher));
    }

    // V5 (legacy, GROUP-ROLES S6a; S6c: blocked мигрируем (true, 0.0)): V4 +
    // per-role LWW-токен ts (f64 bits LE).
    if blob.starts_with(ENTRY_BLOB_MAGIC_V5) {
        let mut p = ENTRY_BLOB_MAGIC_V5.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v5: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v5: bad owner_present flag {other}"
                )));
            }
        };
        // openness (u8).
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v5: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        // role_table (S6a: каждая запись `ENTRY_TABLE_REC_LEN` — dest_hash + role + ts_bits).
        let nr = read_u32(blob, p)? as usize;
        p += 4;
        p = skip_role_entries(blob, p, nr, ENTRY_TABLE_REC_LEN, "v5")?;
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            openness,
            None,
        ));
    }

    // V4 (legacy, GROUP-ROLES S1; S6a: декодим с ts=0.0): V3 + openness + role_table.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V4) {
        let mut p = ENTRY_BLOB_MAGIC_V4.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v4: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v4: bad owner_present flag {other}"
                )));
            }
        };
        // openness (u8).
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v4: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        // role_table.
        let nr = read_u32(blob, p)? as usize;
        p += 4;
        p = skip_role_entries(blob, p, nr, ADDRESS_LEN + 1, "v4")?;
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            openness,
            None,
        ));
    }

    // V3 (legacy SEC-1 P1): magic + map + blocked + owner + session.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V3) {
        let mut p = ENTRY_BLOB_MAGIC_V3.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: capacity ограничена фактической длиной blob (entry ≥ `ENTRY_MAP_REC_MIN_LEN`) —
        // иначе вредоносный n=0xFFFFFFFF аллоцировал бы гигабайты до цикла
        // (сам цикл на bogus-n упрётся в truncation-Err).
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v3: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v3: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v3: bad owner_present flag {other}"
                )));
            }
        };
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v3: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            Openness::Closed,
            None,
        ));
    }

    // V2 (legacy F10-S1 эпоха): magic + map + blocked + session. owner = None.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V2) {
        let mut p = ENTRY_BLOB_MAGIC_V2.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: см. V3 — bound capacity длиной blob.
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v2: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            None,
            Openness::Closed,
            None,
        ));
    }

    // V1 (legacy F8-эпоха): magic + map + session. Blocked не было.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V1) {
        let mut p = ENTRY_BLOB_MAGIC_V1.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: см. V3 — bound capacity длиной blob.
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v1: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v1: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v1: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        return Ok((
            session_blob,
            map,
            BlockTable::new(),
            None,
            Openness::Closed,
            None,
        ));
    }

    // Legacy F4–F6 raw Session::snapshot (без магии).
    Ok((
        blob.to_vec(),
        HashMap::new(),
        BlockTable::new(),
        None,
        Openness::Closed,
        None,
    ))
}

// ─── `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: приглашение без пина ───

/// One unanswered question: a Welcome that arrived without a QR pin, held
/// until the user says yes or no.
///
/// The bytes are kept because consent has to be executable: on "yes" the node
/// joins from exactly these bytes, and there is no way to ask the sender for
/// them again.
#[derive(Debug, Clone, PartialEq)]
struct PendingInviteOffer {
    /// The Welcome itself, as it arrived.
    welcome_bytes: Vec<u8>,
    /// Group the Welcome invites into (from the staged GroupContext).
    group_id: Vec<u8>,
    /// LXMF dest the owner binding claims. A claim, not a proof — see
    /// [`InviteOffer::owner_unverified`].
    owner_dest: [u8; ADDRESS_LEN],
    /// Whether we have never written to this sender ourselves. Decided once,
    /// when the row is created, and kept so the reserve accounting survives a
    /// restart without re-reading the store.
    from_stranger: bool,
    /// How many earlier Welcomes from this sender this row replaced
    /// ([`UNPINNED_INVITE_PROMPTS_PER_SENDER`]).
    superseded: u32,
    /// When the row stops being shown; TTL is [`PENDING_INVITE_TTL_MS`], for
    /// symmetry with the invite window: a question that outlived the
    /// invitation leads to a Welcome its sender already considers dead.
    expires_at_ms: i64,
}

/// What the node shows the user about one held invitation, and what
/// `NodeEvent::GroupInviteOffered` carries.
#[derive(Debug, Clone, PartialEq)]
pub struct InviteOffer {
    /// Who delivered the Welcome (SEC-5 verified `source_hash`).
    pub sender: [u8; ADDRESS_LEN],
    pub group_id: Vec<u8>,
    /// The owner the binding names.
    pub owner_dest: [u8; ADDRESS_LEN],
    /// Always `true` on this path, and said out loud rather than implied: the
    /// address in an owner binding is not tied to the key beside it, so a
    /// group entered without a QR pin shows an owner nobody has verified.
    /// The mark is cleared by nothing short of a pin, which this group by
    /// definition never had.
    pub owner_unverified: bool,
    /// How many earlier Welcomes from this sender the row has replaced.
    pub superseded: u32,
}

/// What an incoming `min:mls_welcome` turned into.
#[derive(Debug)]
pub enum ReceivedWelcome {
    /// The QR pin names the signer of this Welcome: joined, as before.
    Joined(Box<HandleWelcomeOut>),
    /// No pin: a question is now waiting for the user.
    Offered(InviteOffer),
    /// No pin, and this sender already had a question waiting: it was
    /// replaced by this one.
    Superseded(InviteOffer),
    /// No pin and no room. Nothing is sent back to the sender — a refusal
    /// that answered would confirm to a flooder that the address is live.
    Refused {
        /// Distinct senders refused inside the current window; the UI shows
        /// this as one aggregate line, not as rows.
        refused_senders: usize,
    },
}

/// What answering a held invitation did.
#[derive(Debug)]
pub enum InviteAnswer {
    /// "Yes": joined from the held bytes.
    Joined(Box<HandleWelcomeOut>),
    /// "No": the row and its bytes are gone, and the KeyPackage the Welcome
    /// would have spent is released.
    Refused,
    /// No row for that sender — it expired, or was already answered.
    Unknown,
}

/// The three prompt-queue limits as the registry reads them.
///
/// A field rather than three direct constant reads for one reason: arms D3
/// and W2 (`tests/group_unpinned_invite_consent.rs`) are counterfactuals that have
/// to switch a limit off and be seen to go red. Production never writes it —
/// [`GroupRegistry::set_invite_prompt_limits_for_test`] is test-only and
/// `test_only_api_stays_test_only` holds that.
#[derive(Debug, Clone, Copy)]
struct InvitePromptLimits {
    max: usize,
    from_strangers_max: usize,
}

impl Default for InvitePromptLimits {
    fn default() -> Self {
        Self {
            max: UNPINNED_INVITE_PROMPTS_MAX,
            from_strangers_max: UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX,
        }
    }
}

// ─────────────── F4-PREJOIN: снимок pre-join состояния ───────────────

/// Магия снимка pre-join состояния. Версия в самом магике: чужой/старый blob
/// отвергается целиком, а не разбирается наполовину. Прежние версии тут не
/// перечисляются: снимок с чужой магией не читается, и разбирать его
/// наполовину — ровно то, чего версия в магике не допускает.
///
/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: v3, потому что снимок понёс ещё и
/// вопросы, ждущие ответа человека (вместе с байтами Welcome'а, которыми
/// ответ исполняется), и группы, чьего владельца никто не проверял. Снимок v2
/// обязан быть отвергнут целиком, а не прочитан как v3 с пустой очередью:
/// прочитанный так, рестарт терял бы вопросы, оставляя живыми приватные
/// init-key, которым они принадлежат, — это и есть молчаливая половина
/// лечимого дефекта.
const PREJOIN_BLOB_MAGIC_V3: &[u8] = b"min-gp-v3\0";

/// v4 changes only the outstanding section: each group's distinct payloads
/// are written once in a table, and a queue row names its payload by index.
/// In v3 every row carried its own copy, so one Commit fanned out to n
/// members was written n times. A v3 snapshot is still read — the sections
/// are the same, so reading it is not reading half of something else.
const PREJOIN_BLOB_MAGIC_V4: &[u8] = b"min-gp-v4\0";

/// On-disk layout of the outstanding section; the rest of the snapshot is
/// the same in both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PrejoinFormat {
    /// Payload inline in every row.
    V3,
    /// Payload table per group, rows reference it by `u32` index.
    V4,
}

/// Курсор чтения снимка. Отдельный тип, потому что полей семь и ручная
/// арифметика `p += …` на каждом из них — это ровно тот класс, где срез
/// уезжает молча (`WIDTH-DRIFT`: компилятор срезовую арифметику не видит).
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], GroupRegistryError> {
        let end = self.pos.checked_add(n).ok_or_else(|| {
            GroupRegistryError::Registry("prejoin blob: длина переполнила usize".into())
        })?;
        if end > self.buf.len() {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: обрыв на {}..{} из {}",
                self.pos,
                end,
                self.buf.len()
            )));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, GroupRegistryError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, GroupRegistryError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    fn i64(&mut self) -> Result<i64, GroupRegistryError> {
        Ok(self.u64()? as i64)
    }

    fn u8(&mut self) -> Result<u8, GroupRegistryError> {
        Ok(self.take(1)?[0])
    }

    /// Длина-префиксованный кусок.
    fn blob(&mut self) -> Result<Vec<u8>, GroupRegistryError> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    fn addr(&mut self) -> Result<[u8; ADDRESS_LEN], GroupRegistryError> {
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(self.take(ADDRESS_LEN)?);
        Ok(out)
    }

    fn hash32(&mut self) -> Result<[u8; 32], GroupRegistryError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32)?);
        Ok(out)
    }

    /// Ed25519-ключ подписи. Отдельно от [`Self::hash32`], хотя ширина сегодня
    /// та же: ширину называет `ED25519_PUB_LEN`, и разойтись эти двое обязаны
    /// молча — то есть не обязаны (`WIDTH-DRIFT`).
    fn sign_pub(&mut self) -> Result<[u8; ED25519_PUB_LEN], GroupRegistryError> {
        let mut out = [0u8; ED25519_PUB_LEN];
        out.copy_from_slice(self.take(ED25519_PUB_LEN)?);
        Ok(out)
    }

    /// Счётчик записей секции. Кап — против раздутого `u32` из недоверенного
    /// снимка: строка sealed под нашим DEK, но подделанный/битый blob не имеет
    /// права просить аллокацию по числу с диска (`WITH-CAPACITY`, `d33085b`).
    /// Верхняя граница — сколько записей минимального размера вообще влезло бы
    /// в остаток буфера.
    fn count(&mut self) -> Result<usize, GroupRegistryError> {
        let n = self.u32()? as usize;
        let remaining = self.buf.len().saturating_sub(self.pos);
        if n > remaining {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: заявлено {n} записей при {remaining} байт остатка"
            )));
        }
        Ok(n)
    }
}

fn put_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    let n = u32::try_from(bytes.len()).expect("prejoin: кусок влезает в u32");
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_count(out: &mut Vec<u8>, n: usize) {
    let n = u32::try_from(n).expect("prejoin: число записей влезает в u32");
    out.extend_from_slice(&n.to_be_bytes());
}

/// Тег варианта [`FanoutKind`] на диске. Числа, а не строки: сепаратор из
/// строкового литерала уже однажды уехал на трейлинг-пробеле.
const FANOUT_TAG_WELCOME: u8 = 0x01;
const FANOUT_TAG_COMMIT: u8 = 0x02;
/// Retired tags of the two role fan-outs. A snapshot written
/// before the cutover can still hold such a row; it is read past and
/// dropped, the role now travelling in a commit.
const FANOUT_TAG_ROLE_CHANGE: u8 = 0x03;
const FANOUT_TAG_ROLE_CERT: u8 = 0x04;

/// Порядок секций снимка. Меняется ⇒ меняется магия, иначе старый blob
/// разобрался бы как новый и дал бы правдоподобный мусор.
#[derive(Default)]
struct PrejoinSnapshot {
    identity_state: Option<Vec<u8>>,
    pending_invites: Vec<([u8; ADDRESS_LEN], PendingInvite)>,
    issued_keypackages: Vec<([u8; ADDRESS_LEN], IssuedKeyPackage)>,
    outstanding_fanouts: Vec<(Vec<u8>, Vec<OutstandingFanout>)>,
    recent_welcomes: Vec<([u8; 32], i64)>,
    pending_qr_tokens: Vec<([u8; 32], PendingQrToken)>,
    expected_welcome_owners: Vec<([u8; ADDRESS_LEN], ExpectedWelcomeOwner)>,
    pending_invite_offers: Vec<([u8; ADDRESS_LEN], PendingInviteOffer)>,
    unverified_owner_groups: Vec<Vec<u8>>,
}

fn encode_prejoin_blob(snap: &PrejoinSnapshot) -> Vec<u8> {
    encode_prejoin_blob_as(snap, PrejoinFormat::V4)
}

/// The format is a parameter only so that tests can write the v3 snapshot
/// that a node upgraded from it will read; production writes v4.
fn encode_prejoin_blob_as(snap: &PrejoinSnapshot, format: PrejoinFormat) -> Vec<u8> {
    let magic = match format {
        PrejoinFormat::V3 => PREJOIN_BLOB_MAGIC_V3,
        PrejoinFormat::V4 => PREJOIN_BLOB_MAGIC_V4,
    };
    let mut out = Vec::with_capacity(magic.len() + 512);
    out.extend_from_slice(magic);

    match snap.identity_state.as_deref() {
        Some(state) => {
            out.push(1u8);
            put_blob(&mut out, state);
        }
        None => out.push(0u8),
    }

    put_count(&mut out, snap.pending_invites.len());
    for (peer, inv) in &snap.pending_invites {
        out.extend_from_slice(peer);
        put_blob(&mut out, &inv.group_id);
        out.extend_from_slice(&(inv.expires_at_ms as u64).to_be_bytes());
        out.extend_from_slice(&(inv.last_kp_req_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.issued_keypackages.len());
    for (source, issued) in &snap.issued_keypackages {
        out.extend_from_slice(source);
        put_blob(&mut out, &issued.bytes);
        out.extend_from_slice(&(issued.minted_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.outstanding_fanouts.len());
    for (group_id, queue) in &snap.outstanding_fanouts {
        put_blob(&mut out, group_id);
        let table = fanout_payload_table(queue);
        if format == PrejoinFormat::V4 {
            put_count(&mut out, table.len());
            for payload in &table {
                put_blob(&mut out, payload);
            }
        }
        put_count(&mut out, queue.len());
        for f in queue {
            put_blob(&mut out, &f.target_cred);
            let (tag, payload) = match &f.kind {
                FanoutKind::Welcome(b) => (FANOUT_TAG_WELCOME, b),
                FanoutKind::Commit(b) => (FANOUT_TAG_COMMIT, b),
            };
            out.push(tag);
            match format {
                PrejoinFormat::V3 => put_blob(&mut out, payload),
                PrejoinFormat::V4 => {
                    let index = table
                        .iter()
                        .position(|t| same_payload(t, payload))
                        .expect("prejoin: the table was built from this queue");
                    put_count(&mut out, index);
                }
            }
            out.extend_from_slice(&f.target_epoch.to_be_bytes());
            out.extend_from_slice(&(f.last_sent_ms as u64).to_be_bytes());
            out.extend_from_slice(&(f.expires_at_ms as u64).to_be_bytes());
        }
    }

    put_count(&mut out, snap.recent_welcomes.len());
    for (key, first_seen_ms) in &snap.recent_welcomes {
        out.extend_from_slice(key);
        out.extend_from_slice(&(*first_seen_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.pending_qr_tokens.len());
    for (token, pending) in &snap.pending_qr_tokens {
        out.extend_from_slice(token);
        put_blob(&mut out, &pending.group_id);
        out.extend_from_slice(&(pending.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.expected_welcome_owners.len());
    for (owner, pin) in &snap.expected_welcome_owners {
        out.extend_from_slice(owner);
        out.extend_from_slice(&pin.signing_key);
        put_blob(&mut out, &pin.group_id);
        out.extend_from_slice(&(pin.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.pending_invite_offers.len());
    for (sender, offer) in &snap.pending_invite_offers {
        out.extend_from_slice(sender);
        put_blob(&mut out, &offer.welcome_bytes);
        put_blob(&mut out, &offer.group_id);
        out.extend_from_slice(&offer.owner_dest);
        out.push(u8::from(offer.from_stranger));
        out.extend_from_slice(&offer.superseded.to_be_bytes());
        out.extend_from_slice(&(offer.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.unverified_owner_groups.len());
    for group_id in &snap.unverified_owner_groups {
        put_blob(&mut out, group_id);
    }

    out
}

/// Distinct payloads of one group's queue, in first-seen order.
fn fanout_payload_table(queue: &[OutstandingFanout]) -> Vec<&Arc<[u8]>> {
    let mut table: Vec<&Arc<[u8]>> = Vec::new();
    for f in queue {
        let payload = match &f.kind {
            FanoutKind::Welcome(b) | FanoutKind::Commit(b) => b,
        };
        if !table.iter().any(|t| same_payload(t, payload)) {
            table.push(payload);
        }
    }
    table
}

/// Pointer first: rows of one invite share the `Arc`, so the byte compare
/// runs only between payloads that really differ, and stops at the length.
fn same_payload(a: &Arc<[u8]>, b: &Arc<[u8]>) -> bool {
    Arc::ptr_eq(a, b) || a == b
}

fn decode_prejoin_blob(blob: &[u8]) -> Result<PrejoinSnapshot, GroupRegistryError> {
    let mut cur = Cursor::new(blob);
    // Both magics have one length; the assert keeps the single `take` honest.
    const _: () = assert!(PREJOIN_BLOB_MAGIC_V3.len() == PREJOIN_BLOB_MAGIC_V4.len());
    let magic = cur.take(PREJOIN_BLOB_MAGIC_V4.len())?;
    let format = if magic == PREJOIN_BLOB_MAGIC_V4 {
        PrejoinFormat::V4
    } else if magic == PREJOIN_BLOB_MAGIC_V3 {
        PrejoinFormat::V3
    } else {
        return Err(GroupRegistryError::Registry(
            "prejoin blob: чужая магия — снимок не наш либо другой версии".into(),
        ));
    };

    let identity_state = match cur.u8()? {
        0 => None,
        1 => Some(cur.blob()?),
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: неизвестный флаг identity {other}"
            )))
        }
    };

    let n = cur.count()?;
    let mut pending_invites = Vec::with_capacity(n);
    for _ in 0..n {
        let peer = cur.addr()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        let last_kp_req_ms = cur.i64()?;
        pending_invites.push((
            peer,
            PendingInvite {
                group_id,
                expires_at_ms,
                last_kp_req_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut issued_keypackages = Vec::with_capacity(n);
    for _ in 0..n {
        let source = cur.addr()?;
        let bytes = cur.blob()?;
        let minted_at_ms = cur.i64()?;
        issued_keypackages.push((
            source,
            IssuedKeyPackage {
                bytes,
                minted_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut outstanding_fanouts = Vec::with_capacity(n);
    for _ in 0..n {
        let group_id = cur.blob()?;
        let table: Vec<Arc<[u8]>> = match format {
            PrejoinFormat::V3 => Vec::new(),
            PrejoinFormat::V4 => {
                let t = cur.count()?;
                let mut table = Vec::with_capacity(t);
                for _ in 0..t {
                    table.push(Arc::from(cur.blob()?));
                }
                table
            }
        };
        let m = cur.count()?;
        let mut queue = Vec::with_capacity(m);
        for _ in 0..m {
            let target_cred = cur.blob()?;
            let tag = cur.u8()?;
            let payload: Arc<[u8]> = match format {
                PrejoinFormat::V3 => Arc::from(cur.blob()?),
                PrejoinFormat::V4 => {
                    let index = cur.u32()? as usize;
                    table.get(index).cloned().ok_or_else(|| {
                        GroupRegistryError::Registry(format!(
                            "prejoin blob: ссылка на payload {index} при таблице из {}",
                            table.len()
                        ))
                    })?
                }
            };
            let kind = match tag {
                FANOUT_TAG_WELCOME => Some(FanoutKind::Welcome(payload)),
                FANOUT_TAG_COMMIT => Some(FanoutKind::Commit(payload)),
                FANOUT_TAG_ROLE_CERT | FANOUT_TAG_ROLE_CHANGE => None,
                other => {
                    return Err(GroupRegistryError::Registry(format!(
                        "prejoin blob: неизвестный тег fanout 0x{other:02x}"
                    )))
                }
            };
            let target_epoch = cur.u64()?;
            let last_sent_ms = cur.i64()?;
            let expires_at_ms = cur.i64()?;
            let Some(kind) = kind else { continue };
            queue.push(OutstandingFanout {
                target_cred,
                kind,
                target_epoch,
                last_sent_ms,
                expires_at_ms,
            });
        }
        outstanding_fanouts.push((group_id, queue));
    }

    let n = cur.count()?;
    let mut recent_welcomes = Vec::with_capacity(n);
    for _ in 0..n {
        let key = cur.hash32()?;
        recent_welcomes.push((key, cur.i64()?));
    }

    let n = cur.count()?;
    let mut pending_qr_tokens = Vec::with_capacity(n);
    for _ in 0..n {
        let token = cur.hash32()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        pending_qr_tokens.push((
            token,
            PendingQrToken {
                group_id,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut expected_welcome_owners = Vec::with_capacity(n);
    for _ in 0..n {
        let owner = cur.addr()?;
        let signing_key = cur.sign_pub()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        expected_welcome_owners.push((
            owner,
            ExpectedWelcomeOwner {
                signing_key,
                group_id,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut pending_invite_offers = Vec::with_capacity(n);
    for _ in 0..n {
        let sender = cur.addr()?;
        let welcome_bytes = cur.blob()?;
        let group_id = cur.blob()?;
        let owner_dest = cur.addr()?;
        let from_stranger = cur.u8()? != 0;
        let superseded = cur.u32()?;
        let expires_at_ms = cur.i64()?;
        pending_invite_offers.push((
            sender,
            PendingInviteOffer {
                welcome_bytes,
                group_id,
                owner_dest,
                from_stranger,
                superseded,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut unverified_owner_groups = Vec::with_capacity(n);
    for _ in 0..n {
        unverified_owner_groups.push(cur.blob()?);
    }

    if cur.pos != blob.len() {
        return Err(GroupRegistryError::Registry(format!(
            "prejoin blob: {} лишних байт в хвосте",
            blob.len() - cur.pos
        )));
    }

    Ok(PrejoinSnapshot {
        identity_state,
        pending_invites,
        issued_keypackages,
        outstanding_fanouts,
        recent_welcomes,
        pending_qr_tokens,
        expected_welcome_owners,
        pending_invite_offers,
        unverified_owner_groups,
    })
}

#[derive(Debug, Clone)]
struct PendingInvite {
    group_id: Vec<u8>,
    expires_at_ms: i64,
    /// ANNOUNCE-A5: когда последний раз уходил `kp_req` этому пиру. `kp_req`
    /// был одноразовым, и до слима это почти всегда работало: первое же
    /// сообщение приходило
    /// проверяемым. После слима **первое сообщение новому собеседнику
    /// заведомо не проверяется** — он знает нас только по core-ключам и обязан
    /// сперва подтянуть бандл. Без повтора приглашение умирало бы молча,
    /// а группа не создавалась вовсе.
    last_kp_req_ms: i64,
}

/// GROUP-FS F10 S4: per-token pending state на owner-side. Каждый
/// generate_invite_token(group_id) производит независимый 32-байт token и
/// expiry (PENDING_INVITE_TTL_MS = 1 час; mirror pending_invites). На
/// incoming min:qr_invite от scanner'а token lookup'ится по 32-байт ключу;
/// match ⇒ one-shot consume + trigger AddGroupMember.
#[derive(Debug, Clone)]
struct PendingQrToken {
    group_id: Vec<u8>,
    expires_at_ms: i64,
}

/// `GROUP-FABRICATED-IN-OWNERS-NAME`: scanner-side пин из отсканированного QR.
///
/// Раньше пин был одним адресом, и это его и ломало: адрес — хеш от трёх
/// ключей, а binding группы вправе назвать ЛЮБОЙ адрес рядом с ЛЮБЫМ ключом
/// подписи. Mallory, держащий наш KeyPackage, делал группу с адресом Alice и
/// своим ключом, и пин на адрес сходился. Якорь поэтому — сам ключ подписи,
/// прочитанный человеком с экрана Alice, а не выводимая из него величина.
///
/// `group_id` — та же связка для «куда»: пин по одному приглашающему иначе
/// принял бы Welcome в любую его группу, а не в ту, чей QR отсканирован.
/// Пустым он не бывает: `InviteUri.parse` без `gid` отдаёт `null`, а FFI
/// отвергает пустой `group_id_hex`. Поэтому сверка безусловна — ветки
/// «gid не назван ⇒ не сверяем» нет, она была бы fail-open.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedWelcomeOwner {
    /// Ed25519-ключ подписи приглашающего из QR. Сверяется с подписантом
    /// GroupInfo (`provenance.signer_signature_key`) — это тот же ключ, что
    /// `PrivateIdentity::public().sign_pub_bytes()`, потому что
    /// `Identity::from_min_identity` кладёт его и в credential, и в signer.
    signing_key: [u8; ED25519_PUB_LEN],
    /// `gid` из того же QR.
    group_id: Vec<u8>,
    expires_at_ms: i64,
}

pub struct GroupRegistry {
    /// Pre-join singleton-Identity на узел. Используется для:
    /// (1) `handle_kp_request` — генерация свежего KP через `keypackage()`;
    /// (2) `handle_welcome` — decode (private init-key в этом provider).
    /// Lazy init. `join_from_welcome` берёт `Identity` по значению, но
    /// получает КОПИЮ (`Identity::try_clone`), поэтому singleton переживает
    /// и успешный join, и отвергнутый Welcome — перекрывающиеся приглашения
    /// больше не сжигают друг друга (`F4-MULTI-GROUP-IDENTITY`,
    /// `WELCOME-IDENTITY-BURN`). Снимок в `group_prejoin` переживает рестарт.
    identity: Option<Identity>,
    /// TASK-170 §5: group messages this process has delivered.
    dedup: crate::group_dedup::GroupDedup,
    /// `group_id` (raw bytes из `Session::group_id_bytes()`) → entry.
    groups: HashMap<Vec<u8>, GroupEntry>,
    /// `source_hash` будущего члена → `(group_id, expires_at_ms)`. На
    /// incoming kp_resp lookup по `source_hash` (атомарный match: только
    /// тот, кого мы реально ждём, может вызвать add_member).
    /// `PENDING-INVITE-KEYED-BY-PEER-ONLY`: ключ — пара `(peer, group_id)`,
    /// а не один `peer`. По одному лишь адресу второе приглашение того же
    /// человека в другую группу затирало первое молча: `insert` возвращал
    /// прежнее значение, которое никто не читал.
    pending_invites: HashMap<([u8; ADDRESS_LEN], Vec<u8>), PendingInvite>,
    /// `KP-REQ-NO-RATE-LIMIT`: что мы уже выдали этому источнику. Ключ —
    /// `source_hash` запрашивавшего; см. [`GroupRegistry::handle_kp_request`].
    issued_keypackages: HashMap<[u8; ADDRESS_LEN], IssuedKeyPackage>,
    /// `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: моменты чеканок за последнее
    /// окно `PENDING_INVITE_TTL_MS`. Отдельно от `issued_keypackages`,
    /// потому что ту карту успешный join обнуляет целиком (`join_welcome`),
    /// а бюджет обязан пережить join — иначе после каждого вступления
    /// открывается окно ровно на `MAX_PENDING_KEY_PACKAGES` чеканок, то есть
    /// на вытеснение всех ещё висящих приглашений.
    mint_window: VecDeque<i64>,
    /// GROUP-FS F6 S3: per-group queue отложенных fan-out'ов (Welcome к
    /// новому члену + Commit к existing). Tick 60s повторяет неack'нутые.
    outstanding_fanouts: HashMap<Vec<u8>, Vec<OutstandingFanout>>,
    /// GROUP-FS F6 S3: per-group ring-buffer app-msg'ей, которые не
    /// расшифровались (наш epoch отстаёт от sender'а). На `apply_commit`
    /// flush повторяет decrypt; gc сбрасывает по TTL.
    buffered_app_msgs: HashMap<Vec<u8>, VecDeque<BufferedAppMsg>>,
    /// TASK-170 §5: catch-ups from senders that are not yet a leaf here,
    /// waiting for the Commit that makes them one. In memory only.
    catchup_hold: crate::catchup_hold::CatchupHold,
    /// TASK-220: this node's recent group messages, kept for a NACK.
    sent_keep: crate::group_nack::SentKeep,
    /// TASK-220: messages this node gave up on, to name to their carriers.
    nack_queue: crate::group_nack::NackQueue,
    /// TASK-220: ciphertexts this node opened lately; a second copy of one
    /// is not named as lost.
    opened: crate::group_nack::Opened,
    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: per-group очередь commit'ов, которые
    /// не легли, но ещё могут лечь (см. [`DeferredCommit`]). Прогоняется на
    /// каждый входящий commit до неподвижной точки. В RAM (mirror
    /// `buffered_app_msgs`): потеря ничего не хоронит — commit приедет снова
    /// повтором `outstanding_fanouts` отправителя.
    deferred_commits: HashMap<Vec<u8>, VecDeque<DeferredCommit>>,
    /// Incoming commits deferred, by reason — counted on
    /// arrival, whether or not the queue admits them; drain retries are not
    /// counted.
    deferred_by_future_epoch: u64,
    /// GROUP-FS F6 S4: дедуп-окно недавно увиденных Welcome'ов.
    /// Ключ = `blake3(welcome_bytes)[..32]` (детерминистично, не linkable
    /// в wire); значение = `first_seen_ms`. На повторный Welcome с тем же
    /// hash'ем — silent drop. TTL `WELCOME_DEDUP_TTL_MS`.
    recent_welcomes: HashMap<[u8; 32], i64>,
    /// GROUP-FS F10 S4: QR-invite tokens (owner-side pending-table). Key =
    /// 32-байт token из `min://invite?token=…`; value = (group_id, expiry).
    /// One-shot: consume на incoming `min:qr_invite` от scanner'а.
    /// GC через `gc()` на TTL (mirror pending_invites).
    pending_qr_tokens: HashMap<[u8; 32], PendingQrToken>,
    /// GROUP-ROLES S6b: scanner-side TOFU-pin ожидаемых welcome-owner'ов.
    /// Key = `inviter_dest_hash` из отсканированного QR (тот, кому новичок
    /// доверяет out-of-band); value — см. [`ExpectedWelcomeOwner`].
    /// Заполняется на `AcceptInviteByQr`. Consume на успешный join; GC по TTL
    /// (mirror pending_invites).
    expected_welcome_owners: HashMap<[u8; ADDRESS_LEN], ExpectedWelcomeOwner>,
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Welcomes held for the user's
    /// answer, keyed by the sender who delivered them — which is what makes
    /// [`UNPINNED_INVITE_PROMPTS_PER_SENDER`] true by construction. Persisted
    /// in the prejoin snapshot: a row that did not survive a restart would
    /// leave the private init key alive with nothing left to ask about.
    pending_invite_offers: HashMap<[u8; ADDRESS_LEN], PendingInviteOffer>,
    /// Senders whose Welcome found no room, and when. Distinct senders, not
    /// refusals: the aggregate line says "invitations from new senders are
    /// not shown", and a flooder repeating from one address is one sender.
    /// Aged out by the same TTL pass as everything else here.
    refused_invite_senders: HashMap<[u8; ADDRESS_LEN], i64>,
    /// Groups entered through a question rather than a pin. Their owner is
    /// shown as unverified for as long as they exist, because nothing short
    /// of a QR pin can tie the binding's address to its key.
    unverified_owner_groups: BTreeSet<Vec<u8>>,
    /// See [`InvitePromptLimits`]: constants in production, switchable only
    /// by the counterfactual arms.
    invite_prompt_limits: InvitePromptLimits,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: сборочный буфер нарезки
    /// (`min:group_meta_frag`), ключ `(source_hash, blob_id)`. Разные
    /// отправители и конкурентные нарезки от одного отправителя (разный
    /// `blob_id`) не пересекаются. См. [`GroupRegistry::record_fragment`].
    frag_bufs: HashMap<([u8; ADDRESS_LEN], [u8; min_lxmf::GROUP_META_FRAG_ID_LEN]), FragBuf>,
    /// TASK-256: new cuts refused for want of room in [`Self::frag_bufs`].
    frag_refused_full: u64,
    /// TASK-253: the `group_prejoin` row version last read or written (0:
    /// none seen), the base a journaled snapshot is applied over.
    prejoin_version: u64,
    /// TASK-253: a locked store refused the snapshot, and the spool holds
    /// no row of it yet.
    prejoin_unjournaled: bool,
    /// TASK-253: the spool row holding the snapshot a locked store refused.
    prejoin_journal_row: Option<i64>,
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: незавершённая сборка одной
/// нарезки. `chunks[i] = Some(..)` ⇔ фрагмент `i` уже получен.
struct FragBuf {
    total: u16,
    chunks: Vec<Option<Vec<u8>>>,
    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: момент первого фрагмента этой
    /// нарезки. TTL считается от него, а не от последнего фрагмента — иначе
    /// отправитель, доливающий по одному чанку раз в TTL, держал бы буфер
    /// вечно.
    first_seen_ms: i64,
    /// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: отправитель не был известен, когда
    /// нарезка началась (см. [`GroupRegistry::frag_source_is_known`]).
    /// Такие буферы делят пул [`MAX_STRANGER_FRAG_BUFS`].
    stranger: bool,
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: потолок ОДНОВРЕМЕННО начатых
/// (незавершённых) нарезок — DoS-резист против затопления карты бесконечным
/// числом `(source_hash, blob_id)`-пар с `total>1` и одним чанком каждая.
/// Существующие незавершённые нарезки продолжают собираться; новые сверх
/// потолка молча дропаются (mirror `MAX_BLOCKED_SEND_PEERS`) — отправитель,
/// у которого хватает пути, повторит нарезку на следующем tick'е ретрая.
const MAX_FRAG_BUFS: usize = 64;

/// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: потолок частей, ОБЪЯВЛЕННЫХ
/// всеми незавершёнными нарезками вместе (сумма `total`).
///
/// Пока индекс был `u8`, память сборщика держал сам тип: 64 буфера по ≤ 255
/// частей. С `u16` одна нарезка вправе объявить до
/// [`min_lxmf::MAX_GROUP_META_FRAG_PARTS`] частей, и без этого потолка
/// посторонний, заполнив 64 буфера, заказал бы вчетверо больше прежнего.
/// Число равно прежнему худшему случаю — поднятие индекса не поднимает
/// память, а перераспределяет её: меньше одновременных нарезок, зато каждая
/// длиннее. Пин — `record_fragment_refuses_past_the_declared_parts_budget`.
const MAX_FRAG_PARTS_DECLARED: usize = MAX_FRAG_BUFS * u8::MAX as usize;

/// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: доля пула, которую вправе занять
/// нарезки незнакомых отправителей, — по буферам и по объявленным частям.
///
/// Незнакомец законен: Welcome приходит от владельца, которого мы ещё не
/// знаем, поэтому не-членов совсем не отвергаем. Но без своей доли набор
/// одноразовых личностей держал все [`MAX_FRAG_BUFS`] по [`FRAG_BUF_TTL_MS`],
/// и нарезка члена группы не собиралась. Пин —
/// `tests/group_fragment_buffer_exhaustion.rs`.
const MAX_STRANGER_FRAG_BUFS: usize = MAX_FRAG_BUFS / 2;
const MAX_STRANGER_FRAG_PARTS: usize = MAX_FRAG_PARTS_DECLARED / 2;

/// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: сколько незавершённых нарезок держит
/// один незнакомый отправитель. Честному хватает: он шлёт одно приглашение,
/// а повтор целиком приходит раз в `OUTSTANDING_RETRY_MIN_MS`.
const MAX_FRAG_BUFS_PER_STRANGER: usize = 4;

/// `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`: несёт ли нарезка паритетную часть.
///
/// Отправитель добавляет паритет, только когда частей данных две и больше,
/// поэтому `total == 2` он не производит НИКОГДА: одна часть даёт `total = 1`,
/// две — `total = 3`. Значит двойка может прийти только от отправителя без
/// паритета, и читать её надо по-старому, иначе половина чужого сообщения
/// молча уехала бы в «избыточность». Пин — тест
/// `a_total_of_two_is_read_as_two_data_chunks`.
fn has_parity(total: u16) -> bool {
    total >= 3
}

/// Сколько частей нарезки — данные (то есть идут в собранный wire).
///
/// Публична ради ОДНОЙ копии правила: у интеграционных тестов свой сборщик
/// нарезки (`tests/common/mod.rs::group_meta_messages`), и 2026-09-18, когда
/// появился паритет, он разошёлся с этим — склеивал паритет в данные, и
/// `group_control_apply_ack` краснел на `BadSignature`. Пересчитывать правило
/// у себя тестам нельзя.
pub fn data_parts(total: u16) -> usize {
    if has_parity(total) {
        total as usize - 1
    } else {
        total as usize
    }
}

/// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: TTL незавершённой нарезки. Mirror
/// [`BUFFER_TTL_MS`]/[`WELCOME_DEDUP_TTL_MS`] — тот же codebase-стандарт
/// «5 минут» для короткоживущего сборочного состояния, тем же прибором
/// (`gc_expired_frag_bufs`, зовётся из tick'а `on_group_pending`, mirror
/// `gc_expired_buffered`/`gc_expired_welcome_dedup`), и тем же поводом:
/// честная нарезка доезжает за секунды (частичный повтор фрагмента —
/// `GROUP_META_FRAG_SEND_RETRIES` × `GROUP_META_FRAG_SEND_BACKOFF`, миллисекунды;
/// повтор ВСЕГО сообщения целиком — `OUTSTANDING_RETRY_MIN_MS` = 60s, и он
/// приходит с НОВЫМ `blob_id`, так что старый буфер всё равно осиротевает).
/// Только TTL, без LRU-вытеснения живых буферов при переполнении: в отличие
/// от `recent_welcomes` (дедуп-кэш, потерять запись безопасно — максимум
/// пропустят дубликат), вытеснение здесь стирает УЖЕ полученные чанки
/// чужого в процессе собираемого сообщения — то есть текущий трафик хуже
/// временного отказа новому. Патологический отправитель, шлющий по одному
/// чанку `total>1` 64 раза подряд, получает бюджет ещё раз каждые 5 минут —
/// тот же бюджет, что и до этой правки (переполнение), но не навсегда.
const FRAG_BUF_TTL_MS: i64 = 5 * 60_000;

impl Default for GroupRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl GroupRegistry {
    pub fn new() -> Self {
        Self {
            identity: None,
            dedup: crate::group_dedup::GroupDedup::default(),
            groups: HashMap::new(),
            pending_invites: HashMap::new(),
            issued_keypackages: HashMap::new(),
            mint_window: VecDeque::new(),
            outstanding_fanouts: HashMap::new(),
            buffered_app_msgs: HashMap::new(),
            catchup_hold: crate::catchup_hold::CatchupHold::default(),
            sent_keep: crate::group_nack::SentKeep::default(),
            nack_queue: crate::group_nack::NackQueue::default(),
            opened: crate::group_nack::Opened::default(),
            deferred_commits: HashMap::new(),
            deferred_by_future_epoch: 0,
            recent_welcomes: HashMap::new(),
            pending_qr_tokens: HashMap::new(),
            expected_welcome_owners: HashMap::new(),
            pending_invite_offers: HashMap::new(),
            refused_invite_senders: HashMap::new(),
            unverified_owner_groups: BTreeSet::new(),
            invite_prompt_limits: InvitePromptLimits::default(),
            frag_bufs: HashMap::new(),
            frag_refused_full: 0,
            prejoin_version: 0,
            prejoin_unjournaled: false,
            prejoin_journal_row: None,
        }
    }

    /// A registry whose dedup set holds `cap` entries.
    #[cfg(test)]
    pub(crate) fn with_dedup_capacity(cap: usize) -> Self {
        let mut reg = Self::new();
        reg.dedup = crate::group_dedup::GroupDedup::with_capacity(cap);
        reg
    }

    /// TASK-170 §5: remember a delivered group message, or name a repeat.
    pub fn sight_message(
        &mut self,
        group_id: &[u8],
        sender_key: &[u8],
        msg_ts_ms: i64,
        body: &[u8],
        now_ms: i64,
    ) -> crate::group_dedup::Sighting {
        self.dedup
            .sight(group_id, sender_key, msg_ts_ms, body, now_ms)
    }

    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: принять один фрагмент
    /// нарезки. Возвращает `Some(reassembled_wire)`, когда этим фрагментом
    /// собраны все `total` штук (буфер тут же удаляется — one-shot); иначе
    /// `None` (фрагмент учтён, ждём остальные, либо он отвергнут).
    ///
    /// Разный `total` для уже существующего `(source_hash, blob_id)` —
    /// рассинхрон/подмена индексов ⇒ фрагмент отвергается, существующий
    /// буфер НЕ трогается (не даём одному кривому/злонамеренному пакету
    /// испортить уже накопленную честную нарезку). Новый `(source_hash,
    /// blob_id)` сверх [`MAX_FRAG_BUFS`] — сначала [`Self::gc_expired_frag_bufs`]
    /// (`GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: живые буферы моложе
    /// [`FRAG_BUF_TTL_MS`] это не освобождает), и только если после этого
    /// всё ещё нет места — отвергается целиком.
    pub fn record_fragment(
        &mut self,
        source_hash: [u8; ADDRESS_LEN],
        frag: &min_lxmf::GroupMetaFragRef,
        now_ms: i64,
    ) -> Option<Vec<u8>> {
        // `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: парсер уже режет такие
        // фрагменты, но метод публичный, и буфер с `total == 0` не
        // собрался бы никогда.
        if frag.total == 0 || frag.index >= frag.total {
            return None;
        }
        let key = (source_hash, frag.blob_id);
        if !self.frag_bufs.contains_key(&key) {
            let stranger = !self.frag_source_is_known(&source_hash);
            if !self.frag_buf_has_room(frag.total, stranger.then_some(&source_hash)) {
                self.gc_expired_frag_bufs(now_ms);
            }
            while !self.frag_pool_has_room(frag.total)
                && self.evict_heaviest_frag_buf(&source_hash, false)
            {}
            // TASK-258: the strangers' share frees a place the same way,
            // among strangers only.
            while stranger
                && !self.frag_buf_has_room(frag.total, Some(&source_hash))
                && self.evict_heaviest_frag_buf(&source_hash, true)
            {}
            if !self.frag_buf_has_room(frag.total, stranger.then_some(&source_hash)) {
                self.frag_refused_full += 1;
                return None;
            }
            self.frag_bufs.insert(
                key,
                FragBuf {
                    total: frag.total,
                    chunks: vec![None; frag.total as usize],
                    first_seen_ms: now_ms,
                    stranger,
                },
            );
        }
        let buf = self.frag_bufs.get_mut(&key)?;
        if buf.total != frag.total || (frag.index as usize) >= buf.chunks.len() {
            return None;
        }
        buf.chunks[frag.index as usize] = Some(frag.chunk.clone());

        // `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`: последняя часть — паритет, а не
        // данные, и в выход она не идёт. Собрать можно в двух случаях: все
        // данные на месте, либо ровно одна часть стёрта и паритет есть.
        let n_data = data_parts(buf.total);
        let parity_index = buf.total as usize - 1;
        let mut missing = (0..n_data).filter(|i| buf.chunks[*i].is_none());
        let first_missing = missing.next();
        let more_than_one_missing = missing.next().is_some();
        let repairable = first_missing.is_some()
            && !more_than_one_missing
            && has_parity(buf.total)
            && buf.chunks[parity_index].is_some();
        if first_missing.is_some() && !repairable {
            return None;
        }

        let mut buf = self
            .frag_bufs
            .remove(&key)
            .expect("только что вставлен/обновлён");

        if let Some(gap) = first_missing {
            let mut recovered = buf.chunks[parity_index]
                .as_ref()
                .expect("repairable проверил наличие")
                .clone();
            // Ширина XOR'а — длина паритета: отправитель считает его по
            // чанкам, добитым нулями до полной ширины части.
            for (i, chunk) in buf.chunks.iter().enumerate().take(n_data) {
                if i == gap {
                    continue;
                }
                let chunk = chunk.as_ref().expect("стёрта ровно одна часть");
                if chunk.len() > recovered.len() {
                    // Часть длиннее паритета — нарезка не та, за которую себя
                    // выдаёт. Молча отдавать мусор нельзя.
                    return None;
                }
                for (o, b) in recovered.iter_mut().zip(chunk.iter()) {
                    *o ^= *b;
                }
            }
            if gap + 1 == n_data {
                // Последняя часть короче остальных, и её истинную длину
                // приёмник по паритету не узнаёт — только по хвостовым нулям
                // добивки. Догадка безопасна: собранную нарезку дальше
                // проверяет подпись (`node.rs`, `min_lxmf::verify`), поэтому
                // промах деградирует в «сообщение потеряно», а не в порчу.
                while recovered.last() == Some(&0) {
                    recovered.pop();
                }
            }
            buf.chunks[gap] = Some(recovered);
        }

        let mut out = Vec::new();
        for chunk in buf.chunks.into_iter().take(n_data) {
            out.extend_from_slice(&chunk.expect("все данные на месте или восстановлены"));
        }
        Some(out)
    }

    /// GROUP-ROLES S6b: запомнить inviter из отсканированного QR как
    /// доверенного welcome-owner'а (TOFU). Идемпотентно обновляет expiry.
    /// `now_ms` — момент scan'а; TTL = `PENDING_INVITE_TTL_MS` (mirror
    /// pending-invite). Вызывается из `AcceptInviteByQr` после отправки token'а.
    pub fn expect_welcome_owner(
        &mut self,
        inviter_dest: [u8; ADDRESS_LEN],
        inviter_key: [u8; ED25519_PUB_LEN],
        group_id: Vec<u8>,
        now_ms: i64,
    ) {
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.expected_welcome_owners.insert(
            inviter_dest,
            ExpectedWelcomeOwner {
                signing_key: inviter_key,
                group_id,
                expires_at_ms,
            },
        );
    }

    /// GROUP-ROLES S6b + `GROUP-FABRICATED-IN-OWNERS-NAME`: TOFU-решение по
    /// welcome-owner'у (pure, тестируемо).
    ///
    /// `true` ⇔ нет активных ожиданий (не-QR join — fallback на SEC-5
    /// source-verify / прежний S5 baseline; подлинности там нет, это
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`) ЛИБО пин на `inviter_dest`
    /// есть и совпал **весь**: ключ подписи и group_id.
    ///
    /// Все три величины нужны врозь.
    /// - Адрес без ключа — старое правило, и оно фабрикуется: binding вправе
    ///   поставить чужой адрес рядом со своим ключом.
    /// - Ключ без адреса не сказал бы, КЕМ приглашающий приходится группе
    ///   (владелец по binding'у или admin по сертификату) — эту половину
    ///   резолвит `join_welcome` до вызова.
    /// - Ключ без group_id принял бы Welcome в любую группу приглашающего, а
    ///   не в ту, чей QR отсканирован.
    pub fn welcome_owner_allowed(
        &self,
        inviter_dest: &[u8; ADDRESS_LEN],
        signer_key: &[u8],
        group_id: &[u8],
    ) -> bool {
        if self.expected_welcome_owners.is_empty() {
            return true;
        }
        self.expected_welcome_owners
            .get(inviter_dest)
            .is_some_and(|pin| pin.signing_key.as_slice() == signer_key && pin.group_id == group_id)
    }

    /// GROUP-ROLES S6b: consume ожидание после успешного join (one-shot,
    /// зеркало pending_invites). No-op если ожидания не было.
    pub fn consume_expected_welcome_owner(&mut self, owner_dest: &[u8; ADDRESS_LEN]) {
        self.expected_welcome_owners.remove(owner_dest);
    }

    /// Number of active welcome-owner ожиданий (тесты + диагностика).
    pub fn expected_welcome_owner_count(&self) -> usize {
        self.expected_welcome_owners.len()
    }

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: does an armed QR pin name the
    /// leaf that signed this Welcome's GroupInfo?
    ///
    /// Separate from [`Self::welcome_owner_allowed`], which answers a
    /// different question and answers `true` on an empty map — that is the
    /// join rule, and "nothing to compare against" is a legitimate pass for
    /// it. Here an empty map is the whole defect: it means nobody was
    /// scanned, and the user has to be asked instead. The key is the signer,
    /// because that is the one value in a Welcome that openmls has already
    /// checked against the tree.
    pub fn welcome_is_pinned(&self, signer_key: &[u8], group_id: &[u8]) -> bool {
        self.expected_welcome_owners
            .values()
            .any(|pin| pin.signing_key.as_slice() == signer_key && pin.group_id == group_id)
    }

    /// Incoming `min:mls_welcome`, one decision: join it or hold it.
    ///
    /// The Welcome is read first ([`Session::peek_owned_welcome`], on a
    /// throwaway copy of the pre-join identity — never on the singleton,
    /// whose private init key the join on "yes" still needs). If a pin names
    /// its signer, this is the QR path and the join happens exactly as
    /// before. Otherwise the node does **not** join: it files a question,
    /// and `NodeEvent::GroupInviteOffered` puts it in front of the user.
    ///
    /// Nothing is sent back to the sender on any outcome, refusal included.
    pub fn receive_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        source_hash: [u8; ADDRESS_LEN],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<ReceivedWelcome, GroupRegistryError> {
        let identity = self.ensure_identity(me)?;
        let preview = Session::peek_owned_welcome(identity, welcome_bytes)?;
        if self.welcome_is_pinned(&preview.signer_signature_key, &preview.group_id) {
            return self
                .join_welcome(me, welcome_bytes, store)
                .map(|out| ReceivedWelcome::Joined(Box::new(out)));
        }
        let from_stranger = !store
            .outbox_has_any_to(&source_hash)
            .map_err(|e| GroupRegistryError::Store(format!("outbox_has_any_to: {e}")))?;
        let superseded = match self.pending_invite_offers.get(&source_hash) {
            // The sender already holds the one row he is entitled to, so this
            // Welcome replaces it instead of taking a second.
            //
            // The replaced bytes are dropped WITHOUT releasing their
            // KeyPackage: a repeat from the same sender is encrypted to the
            // same minted KeyPackage (`handle_kp_request` returns what it
            // already gave him), so forgetting it here would disarm the very
            // row that replaced it.
            Some(existing) => Some(existing.superseded.saturating_add(1)),
            None => {
                let limits = self.invite_prompt_limits;
                let strangers = self.invite_offers_from_strangers();
                let full = self.pending_invite_offers.len() >= limits.max;
                let strangers_full = from_stranger && strangers >= limits.from_strangers_max;
                if full || strangers_full {
                    // Refuse the new one rather than evict a waiting one: a
                    // row the user has not seen yet is the thing the queue
                    // exists to protect. The sender is told nothing.
                    self.refused_invite_senders.insert(source_hash, now_ms);
                    tracing::info!(
                        sender = %hex::encode(source_hash),
                        from_stranger,
                        rows = self.pending_invite_offers.len(),
                        strangers,
                        "unpinned invite refused: the prompt queue is full for this sender's class",
                    );
                    return Ok(ReceivedWelcome::Refused {
                        refused_senders: self.refused_invite_senders.len(),
                    });
                }
                None
            }
        };
        let offer = PendingInviteOffer {
            welcome_bytes: welcome_bytes.to_vec(),
            group_id: preview.group_id.clone(),
            owner_dest: preview.owner_dest,
            // Kept from the row being replaced: whether the victim ever wrote
            // to this address is a fact about the pair, not about the
            // Welcome, and re-reading it per Welcome would let a flooder
            // change his class by resending.
            from_stranger: self
                .pending_invite_offers
                .get(&source_hash)
                .map(|existing| existing.from_stranger)
                .unwrap_or(from_stranger),
            superseded: superseded.unwrap_or(0),
            expires_at_ms: now_ms.saturating_add(PENDING_INVITE_TTL_MS),
        };
        let out = InviteOffer {
            sender: source_hash,
            group_id: offer.group_id.clone(),
            owner_dest: offer.owner_dest,
            owner_unverified: true,
            superseded: offer.superseded,
        };
        self.pending_invite_offers.insert(source_hash, offer);
        // The row has to survive a restart: without it the spent slot of the
        // key-package pool stays taken and there is nothing left to ask
        // about.
        self.persist_prejoin(me, store);
        match superseded {
            Some(_) => Ok(ReceivedWelcome::Superseded(out)),
            None => Ok(ReceivedWelcome::Offered(out)),
        }
    }

    /// The user's answer to one held invitation.
    ///
    /// "Yes" joins from the held bytes — from the singleton identity, whose
    /// private init key the question deliberately did not spend. "No" drops
    /// the row and releases that key
    /// ([`Identity::forget_welcome_keypackages`]), so that a refusal frees a
    /// pool slot exactly as joining does.
    pub fn answer_group_invite(
        &mut self,
        me: &PrivateIdentity,
        sender: &[u8; ADDRESS_LEN],
        accept: bool,
        store: &mut min_store::Store,
        _now_ms: i64,
    ) -> Result<InviteAnswer, GroupRegistryError> {
        let Some(offer) = self.pending_invite_offers.remove(sender) else {
            return Ok(InviteAnswer::Unknown);
        };
        if !accept {
            self.forget_offer_keypackages(&offer.welcome_bytes);
            self.persist_prejoin(me, store);
            return Ok(InviteAnswer::Refused);
        }
        let joined = self.join_welcome(me, &offer.welcome_bytes, store);
        if let Ok(out) = &joined {
            // Nothing verified who owns this group: the user vouched for the
            // sender, not for the binding.
            self.unverified_owner_groups.insert(out.group_id.clone());
        }
        self.persist_prejoin(me, store);
        joined.map(|out| InviteAnswer::Joined(Box::new(out)))
    }

    /// `KP-MINT-UNBOUNDED`: release the KeyPackage a held Welcome would have
    /// spent. Called when the user says no and when a row expires — the two
    /// ways a question ends without a join.
    fn forget_offer_keypackages(&self, welcome_bytes: &[u8]) {
        let Some(identity) = self.identity.as_ref() else {
            return;
        };
        match identity.forget_welcome_keypackages(welcome_bytes) {
            Ok(freed) => tracing::debug!(freed, "kp-cap: released after a declined invitation"),
            Err(e) => tracing::warn!(error = ?e, "kp-cap: forget_welcome_keypackages failed"),
        }
    }

    /// TASK-225: whether the identity still holds the private half of a
    /// memoized KeyPackage. An error reads as "no": a fresh mint is the
    /// answer that cannot be dead.
    fn holds_issued_keypackage(&self, kp_bytes: &[u8]) -> bool {
        let Some(identity) = self.identity.as_ref() else {
            return false;
        };
        identity.holds_keypackage(kp_bytes).unwrap_or_else(|e| {
            tracing::warn!(error = ?e, "kp memo: holds_keypackage failed — minting afresh");
            false
        })
    }

    /// How many prompt rows belong to senders we have never written to.
    fn invite_offers_from_strangers(&self) -> usize {
        self.pending_invite_offers
            .values()
            .filter(|offer| offer.from_stranger)
            .count()
    }

    /// Unanswered questions (tests, diagnostics, UI count).
    pub fn pending_invite_offer_count(&self) -> usize {
        self.pending_invite_offers.len()
    }

    /// Unanswered questions from senders we have never written to.
    pub fn pending_invite_offers_from_strangers(&self) -> usize {
        self.invite_offers_from_strangers()
    }

    /// How many earlier Welcomes this sender's row has replaced; `None` when
    /// he holds no row.
    pub fn pending_invite_offer_superseded(&self, sender: &[u8; ADDRESS_LEN]) -> Option<u32> {
        self.pending_invite_offers
            .get(sender)
            .map(|offer| offer.superseded)
    }

    /// Distinct senders refused for lack of room inside the current window.
    pub fn refused_invite_senders(&self) -> usize {
        self.refused_invite_senders.len()
    }

    /// Was this group entered by answering a question rather than by a pin?
    /// `true` ⇒ its owner is a claim nobody checked, and the UI says so.
    pub fn group_owner_unverified(&self, group_id: &[u8]) -> bool {
        self.unverified_owner_groups.contains(group_id)
    }

    /// Size of the pre-join identity's serialised state (tests +
    /// diagnostics). Arm D2 reads it before and after a question is staged:
    /// unchanged ⇒ the staging really happened somewhere else.
    pub fn identity_state_len(&mut self, me: &PrivateIdentity) -> usize {
        self.ensure_identity(me)
            .ok()
            .and_then(|identity| identity.serialize_state().ok())
            .map(|state| state.len())
            .unwrap_or(0)
    }

    /// Counterfactual instrument for arms D3 and W2: replaces the two queue
    /// limits. Test-only; `test_only_api_stays_test_only` fails if production
    /// ever calls it.
    pub fn set_invite_prompt_limits_for_test(&mut self, max: usize, from_strangers_max: usize) {
        self.invite_prompt_limits = InvitePromptLimits {
            max,
            from_strangers_max,
        };
    }

    /// Counterfactual instrument for arm D2: hands out the singleton pre-join
    /// identity itself, so the arm can stage a Welcome on it instead of on a
    /// copy and spend the private init key a later join needs. Test-only —
    /// `test_only_api_stays_test_only` lists it, and it is deliberately not
    /// wrapped here: a wrapper would be a production-half call site of
    /// `Session::peek_owned_welcome_on_this_identity_for_test` and would keep
    /// that symbol off the same list.
    pub fn prejoin_identity_for_test(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<&Identity, GroupRegistryError> {
        let identity = self.ensure_identity(me)?;
        Ok(&*identity)
    }

    /// Lazy-init pre-join singleton-Identity.
    fn ensure_identity(
        &mut self,
        me: &PrivateIdentity,
    ) -> Result<&mut Identity, GroupRegistryError> {
        if self.identity.is_none() {
            self.identity = Some(Identity::from_min_identity(me)?);
        }
        Ok(self.identity.as_mut().expect("identity just set"))
    }

    /// Number of active groups (для тестов + диагностики).
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// Number of pending-invites (для тестов + диагностики).
    pub fn pending_count(&self) -> usize {
        self.pending_invites.len()
    }

    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: адреса членов группы,
    /// которых узел знает **сам**, а не со слов вызывающего.
    ///
    /// Зачем: состав группы в UI собирается только из событий, а они теряются
    /// (переполнение шины на Rust-стороне; отсутствие подписчика после
    /// `onStop` на Kotlin-стороне). Пересинхронизироваться было не у кого —
    /// снимок ролей фильтровался по списку, который прислал сам вызывающий,
    /// то есть отражал ту же уехавшую копию.
    ///
    /// Авторитетность и её граница названы точно: членство берётся из
    /// MLS-дерева (`other_members_credentials`), адрес к credential'у — из
    /// `dest_hash_map`, который заполняется **announce-проверенными** парами
    /// (`learn_member_credentials`). Поэтому член, ни разу не
    /// анонсировавшийся, сюда не попадёт — это та же граница, что названа в
    /// докблоке [`Self::member_credential`], а не отдельный дефект.
    /// Owner добавляется отдельно: его пара — пин авторизации, а не запись
    /// карты.
    pub fn known_member_dests(&self, group_id: &[u8]) -> Vec<[u8; ADDRESS_LEN]> {
        let Some(entry) = self.groups.get(group_id) else {
            return Vec::new();
        };
        let live = entry.session.other_members_credentials();
        let mut out: Vec<[u8; ADDRESS_LEN]> = entry
            .dest_hash_map
            .iter()
            .filter(|(_, cred)| live.iter().any(|c| c == *cred))
            .map(|(dest, _)| *dest)
            .collect();
        if let Some(owner) = entry.owner_dest_hash {
            out.push(owner);
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: адреса, заблокированные в группе
    /// **сейчас**. До этого наружу были только предикаты (`is_blocked`,
    /// `is_blocked_anywhere`), то есть спросить «кто заблокирован» было
    /// нельзя — можно было лишь проверить догадку. Из-за этого UI, чья карта
    /// блокировок live-only и на старте процесса пуста, после рестарта не
    /// показывал пункт «Разблокировать»: Rust продолжал блокировать, а снять
    /// блокировку стало невозможно.
    ///
    /// Отдаются только записи со `blocked == true`: запись `(false, ts)`
    /// существует ради LWW-replay и блокировкой не является. Порядок —
    /// по адресу (`BTreeMap`), то есть стабилен между вызовами.
    /// Неизвестная группа ⇒ пустой вектор.
    pub fn blocked_snapshot(&self, group_id: &[u8]) -> Vec<[u8; ADDRESS_LEN]> {
        self.groups
            .get(group_id)
            .map(|e| {
                e.blocked
                    .iter()
                    .filter(|(_, (blocked, _))| *blocked)
                    .map(|(dest, _)| *dest)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: размер LWW-таблицы
    /// `blocked` группы, ограниченной [`MAX_LWW_TABLE_ENTRIES`]. `None` —
    /// группы нет.
    pub fn lww_table_size(&self, group_id: &[u8]) -> Option<usize> {
        self.groups.get(group_id).map(|e| e.blocked.len())
    }

    /// `KP-MINT-UNBOUNDED`: сколько выданных KeyPackage'ей ещё держит
    /// pre-join identity. Потолок — `min_ratchet::MAX_PENDING_KEY_PACKAGES`;
    /// `0` до первого `kp_req` (identity создаётся лениво).
    pub fn pending_keypackage_count(&self) -> usize {
        self.identity
            .as_ref()
            .map(|i| i.pending_keypackage_count())
            .unwrap_or(0)
    }

    /// How many incoming commits were deferred for a missing
    /// earlier epoch — since C3 the only reason a commit waits. Repeats
    /// driven from the queue are not counted.
    pub fn deferred_future_epoch_count(&self) -> u64 {
        self.deferred_by_future_epoch
    }

    /// `KP-MINT-UNBOUNDED`: сколько KeyPackage'ей вытеснено капом. `> 0` ⇒
    /// входящих `kp_req` больше, чем узел способен держать одновременно —
    /// либо спам, либо кап тесен для реальной нагрузки.
    pub fn evicted_keypackage_count(&self) -> u64 {
        self.identity
            .as_ref()
            .map(|i| i.evicted_keypackage_count())
            .unwrap_or(0)
    }

    /// Production load-path: на startup'е
    /// (`node.rs` после `GroupRegistry::new()`) перечитываем все sealed
    /// `mls_groups`-row'ы для текущей identity и восстанавливаем active
    /// [`GroupEntry`] в памяти. Без этой проводки активные группы не
    /// переживают рестарт узла (saved on disk, never reloaded).
    ///
    /// Контракт:
    /// - Идемпотентный: повторный вызов на полной registry — overwrites
    ///   entries теми же session-snapshot'ами (consistency-safe; session
    ///   self-contained). Caller обычно зовёт ровно раз сразу после `new()`.
    /// - Skip-tombstones: row с empty `blob` (left/removed/wiped) ИЛИ
    ///   tombstone-decoded (`session_blob.is_empty()`) пропускается без
    ///   ошибки. `previous_membership`-флаг хранится в row → UI знает что
    ///   это был member через [`min_store::Store::mls_group_load`], не через restore.
    /// - Skip-corrupt: row с unreadable `blob` (unseal/decode err) логируется
    ///   `warn!` и пропускается — лучше потерять одну группу чем брикнуть
    ///   весь startup-pipeline (зеркало `replay_outbox_at_startup`-policy).
    ///
    /// Все группы для текущей identity лежат под одним `credential_pk` =
    /// `Identity::from_min_identity(me).credential_pubkey()` (determinism:
    /// signer pubkey = `me.public().sign_pub` — `from_min_identity` не
    /// рандомизирует). Поэтому `mls_group_list_by_cred(cred_pk)` отдаёт
    /// ровно те group_id'ы, которые принадлежат текущему узлу.
    ///
    /// Возвращает количество восстановленных активных entry (без tombstone/
    /// corrupt). `Err` только если list_by_cred сам упал на SQL-уровне —
    /// per-group ошибки skip-логируются, не пробрасываются.
    pub fn restore_from_store(
        &mut self,
        me: &PrivateIdentity,
        store: &min_store::Store,
    ) -> Result<usize, GroupRegistryError> {
        let identity = Identity::from_min_identity(me)?;
        let credential_pk = identity.credential_pubkey();
        let group_ids = store
            .mls_group_list_by_cred(&credential_pk)
            .map_err(|e| GroupRegistryError::Store(format!("list_by_cred: {e}")))?;
        let mut restored = 0usize;
        for gid in group_ids {
            let row = match store.mls_group_load(&gid) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: mls_group_load failed, skipping");
                    continue;
                }
            };
            // Tombstone (legacy/explicit): empty raw blob → группа покинута/
            // удалена. Сохраняем строку для UI («previous_membership»), но
            // активный entry не создаём.
            if row.blob.is_empty() {
                continue;
            }
            let (session_blob, dest_hash_map, blocked, owner_dest_hash, openness, sole_voucher) =
                match decode_entry_blob(&row.blob) {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: decode_entry_blob failed, skipping");
                        continue;
                    }
                };
            // Tombstone-v2 (decoder valid но session_blob пустой) — тоже skip.
            if session_blob.is_empty() {
                continue;
            }
            let session = match Session::from_snapshot(&session_blob) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&gid), error = %e,
                        "GROUP restore: Session::from_snapshot failed, skipping");
                    continue;
                }
            };
            self.groups.insert(
                gid,
                GroupEntry {
                    session,
                    credential_pk: row.credential_pk,
                    persisted_version: row.version,
                    dest_hash_map,
                    previous_membership: row.previous_membership,
                    blocked,
                    owner_dest_hash,
                    openness,
                    sole_voucher,
                    unsaved: false,
                    prior_unread: false,
                    unjournaled: false,
                    journal_row: None,
                },
            );
            restored += 1;
        }
        // `F4-PREJOIN`: pre-join состояние поднимается ТЕМ ЖЕ boot-вызовом, в
        // том же `spawn_blocking`. Ошибка здесь не имеет права уронить restore
        // групп: вступившие группы и незаконченные приглашения — независимые
        // предметы, и потеря второго не повод потерять первое.
        if let Err(e) = self.restore_prejoin(me, store) {
            tracing::warn!(error = %e, "GROUP restore: pre-join снимок не поднят — продолжаем без него");
        }
        Ok(restored)
    }

    /// TASK-252: writes every group a locked store refused. The node calls
    /// this on `DekUnlock`. Returns how many groups reached the disk; one the
    /// store still refuses stays unsaved and is tried again on the next
    /// unlock.
    pub fn persist_unsaved(&mut self, store: &mut min_store::Store) -> usize {
        let mut saved = 0usize;
        for (group_id, entry) in self.groups.iter_mut().filter(|(_, e)| e.unsaved) {
            match persist_entry(entry, group_id, store) {
                Ok(()) if !entry.unsaved => saved += 1,
                Ok(()) => {}
                Err(e) => tracing::warn!(group_id = %hex::encode(group_id), error = %e,
                    "GROUP unlock: unsaved state not written"),
            }
        }
        saved
    }

    /// TASK-252: seal every group whose unsaved state changed to the spool,
    /// so a process death before unlock does not lose it. With «background
    /// delivery» off nothing is written while locked, and the state lives in
    /// memory only. Returns how many rows were written.
    pub fn journal_unsaved(
        &mut self,
        store: &min_store::Store,
        me: &PrivateIdentity,
        background_delivery: bool,
        now_ms: i64,
    ) -> usize {
        if !background_delivery {
            return 0;
        }
        let mut written = 0usize;
        for (group_id, entry) in self.groups.iter_mut().filter(|(_, e)| e.unjournaled) {
            match entry.journal(group_id, store, me, now_ms) {
                Ok(()) => written += 1,
                Err(e) => tracing::warn!(group_id = %hex::encode(group_id), error = %e,
                    "GROUP journal: unsaved state not journaled"),
            }
        }
        if self.prejoin_unjournaled {
            match self.journal_prejoin(store, me, now_ms) {
                Ok(()) => written += 1,
                Err(e) => tracing::warn!(error = %e, "pre-join journal: snapshot not journaled"),
            }
        }
        written
    }

    /// TASK-252: at start, before [`Self::restore_from_store`], write the
    /// journal a previous run left in the spool. The latest row of each
    /// group is applied when the disk has not moved past the state it was
    /// built on; every row of the group is used up either way. A locked
    /// store leaves the journal for a start that can write. The pre-join
    /// snapshot (TASK-253) is applied the same way. Returns how many rows
    /// were written, groups and snapshot together.
    pub fn apply_journal(me: &PrivateIdentity, store: &mut min_store::Store) -> usize {
        if store.is_locked() {
            return 0;
        }
        let rows = match store.spool_list() {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "GROUP journal: spool_list failed");
                return 0;
            }
        };
        let mut latest: BTreeMap<Vec<u8>, (crate::spool::GroupStateSpoolRecord, Vec<i64>)> =
            BTreeMap::new();
        let mut prejoin: Option<(crate::spool::PrejoinSpoolRecord, Vec<i64>)> = None;
        for (id, sealed) in rows {
            let rec = match crate::spool::unseal(me, &sealed) {
                Ok(crate::spool::SpoolEntry::GroupState(rec)) => rec,
                Ok(crate::spool::SpoolEntry::Prejoin(rec)) => {
                    let mut ids = prejoin.take().map(|(_, ids)| ids).unwrap_or_default();
                    ids.push(id);
                    prejoin = Some((rec, ids));
                    continue;
                }
                _ => continue,
            };
            match latest.get_mut(&rec.group_id) {
                Some((last, ids)) => {
                    *last = rec;
                    ids.push(id);
                }
                None => {
                    latest.insert(rec.group_id.clone(), (rec, vec![id]));
                }
            }
        }
        let mut applied = 0usize;
        for (group_id, (rec, ids)) in latest {
            let row = match store.mls_group_load(&group_id) {
                Ok(row) => row,
                Err(e) => {
                    tracing::warn!(group_id = %hex::encode(&group_id), error = %e,
                        "GROUP journal: mls_group_load failed, the journal stays");
                    continue;
                }
            };
            let current = match &row {
                None => rec.prior_unread || rec.base_version == 0,
                Some(r) if rec.prior_unread => r.blob.is_empty() || r.epoch < rec.epoch,
                Some(r) => r.version == rec.base_version,
            };
            if current {
                let (expected, previous_membership) = match &row {
                    Some(r) => (r.version, rec.previous_membership || r.previous_membership),
                    None => (0, rec.previous_membership),
                };
                if let Err(e) = store.mls_group_save_cas(
                    &group_id,
                    &rec.credential_pk,
                    &rec.blob,
                    rec.epoch,
                    previous_membership,
                    expected,
                ) {
                    tracing::warn!(group_id = %hex::encode(&group_id), error = %e,
                        "GROUP journal: save failed, the journal stays");
                    continue;
                }
                applied += 1;
            } else {
                tracing::info!(group_id = %hex::encode(&group_id),
                    "GROUP journal: the disk moved past the journal, dropped");
            }
            for id in ids {
                if let Err(e) = store.spool_delete(id) {
                    tracing::warn!(spool_id = id, error = %e, "GROUP journal: spool_delete failed");
                }
            }
        }
        if let Some((rec, ids)) = prejoin {
            applied += Self::apply_prejoin_journal(me, store, &rec, &ids);
        }
        applied
    }

    /// TASK-253: write the latest journaled pre-join snapshot when the row on
    /// disk is still the one it was built on, and use the journal up. A
    /// failed read or write leaves the journal for the next start.
    fn apply_prejoin_journal(
        me: &PrivateIdentity,
        store: &mut min_store::Store,
        rec: &crate::spool::PrejoinSpoolRecord,
        ids: &[i64],
    ) -> usize {
        let key = Self::prejoin_row_key(me);
        let disk_version = match store.group_prejoin_load(&key) {
            Ok(row) => row.map_or(0, |r| r.version),
            Err(e) => {
                tracing::warn!(error = %e, "pre-join journal: load failed, the journal stays");
                return 0;
            }
        };
        let mut applied = 0usize;
        if disk_version == rec.base_version {
            if let Err(e) = store.group_prejoin_save(&key, &rec.blob) {
                tracing::warn!(error = %e, "pre-join journal: save failed, the journal stays");
                return 0;
            }
            applied = 1;
        } else {
            tracing::info!(
                disk_version,
                base_version = rec.base_version,
                "pre-join journal: the disk moved past the journal, dropped"
            );
        }
        for &id in ids {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "pre-join journal: spool_delete failed");
            }
        }
        applied
    }

    /// Ключ строки `group_prejoin`. Равен `Identity::credential_pubkey()` по
    /// построению: `Identity::from_min_identity` кладёт в credential ровно
    /// байты Ed25519-pubkey и из них же строит signer
    /// (`min-ratchet/src/lib.rs:262-272`). Берём напрямую, чтобы не строить
    /// openmls-провайдер ради 32 байт на каждой записи снимка.
    fn prejoin_row_key(me: &PrivateIdentity) -> Vec<u8> {
        me.public().sign_pub_bytes().to_vec()
    }

    /// `F4-PREJOIN`: записать снимок pre-join состояния. Возвращает `true`,
    /// если снимок лёг на диск.
    ///
    /// **Fail-soft, и это требование, а не удобство.** Запертый Tier-2 DEK
    /// (`SEC-9`, экран заблокирован) даёт `Err(Locked)` на записи. Отдать эту
    /// ошибку наверх означало бы, что при запертом экране `handle_kp_request`
    /// перестаёт выдавать KeyPackage, то есть «вас нельзя пригласить в
    /// группу», — тогда как до персистентности он в этой ситуации спокойно
    /// работал через RAM. Поэтому **RAM остаётся авторитетным**, а
    /// персистентность — best-effort write-through: не смогли записать —
    /// сказали в лог и поехали дальше.
    ///
    /// `buffered_app_msgs` в снимок НЕ входит намеренно: это единственная из
    /// восьми карт, потеря которой ничего не хоронит (нерасшифрованные
    /// app-msg'и приходят снова с отправителя), а весит она ciphertext'ами и
    /// переписывалась бы на каждом входящем сообщении.
    ///
    /// TASK-253: a locked store marks the snapshot for the journal
    /// ([`Self::journal_unsaved`]); a save that lands uses the journal row up.
    pub fn persist_prejoin(&mut self, me: &PrivateIdentity, store: &mut min_store::Store) -> bool {
        let Some(blob) = self.prejoin_blob() else {
            return false;
        };
        match store.group_prejoin_save(&Self::prejoin_row_key(me), &blob) {
            Ok(version) => {
                tracing::trace!(version, bytes = blob.len(), "pre-join снимок записан");
                self.prejoin_version = version;
                self.prejoin_unjournaled = false;
                self.drop_prejoin_journal_row(store);
                true
            }
            Err(min_store::StoreError::Locked) => {
                tracing::debug!(
                    "pre-join не персистировано: locked DEK — состояние живёт в RAM до разблокировки"
                );
                self.prejoin_unjournaled = true;
                false
            }
            Err(e) => {
                tracing::warn!(error = %e, "pre-join снимок не записан");
                false
            }
        }
    }

    /// The encoded pre-join snapshot, or `None` when the identity state does
    /// not serialize.
    fn prejoin_blob(&self) -> Option<Vec<u8>> {
        let identity_state = match self.identity.as_ref().map(|i| i.serialize_state()) {
            Some(Ok(state)) => Some(state),
            Some(Err(e)) => {
                tracing::warn!(error = ?e, "pre-join: serialize_state failed — снимок не записан");
                return None;
            }
            None => None,
        };

        // Детерминированный порядок: карты — `HashMap`, их итератор варьирует
        // порядок от запуска к запуску, и снимок был бы нестабилен побайтово.
        let mut pending_invites: Vec<_> = self
            .pending_invites
            .iter()
            .map(|((peer, _), v)| (*peer, v.clone()))
            .collect();
        // Ключ снимка — по-прежнему один `peer` (формат снимка не меняется:
        // `group_id` и так лежит в значении), поэтому сортировка обязана
        // учитывать и его, иначе два приглашения одного адреса дадут
        // нестабильный побайтово снимок.
        pending_invites.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.group_id.cmp(&b.1.group_id)));
        let mut issued_keypackages: Vec<_> = self
            .issued_keypackages
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        issued_keypackages.sort_by_key(|a| a.0);
        let mut outstanding_fanouts: Vec<_> = self
            .outstanding_fanouts
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        outstanding_fanouts.sort_by(|a, b| a.0.cmp(&b.0));
        let mut recent_welcomes: Vec<_> =
            self.recent_welcomes.iter().map(|(k, v)| (*k, *v)).collect();
        recent_welcomes.sort_by_key(|a| a.0);
        let mut pending_qr_tokens: Vec<_> = self
            .pending_qr_tokens
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        pending_qr_tokens.sort_by_key(|a| a.0);
        let mut expected_welcome_owners: Vec<_> = self
            .expected_welcome_owners
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        expected_welcome_owners.sort_by_key(|a| a.0);
        let mut pending_invite_offers: Vec<_> = self
            .pending_invite_offers
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        pending_invite_offers.sort_by_key(|a| a.0);
        // `BTreeSet` ⇒ already ordered; collected rather than borrowed
        // because the snapshot owns its sections.
        let unverified_owner_groups: Vec<Vec<u8>> =
            self.unverified_owner_groups.iter().cloned().collect();

        Some(encode_prejoin_blob(&PrejoinSnapshot {
            identity_state,
            pending_invites,
            issued_keypackages,
            outstanding_fanouts,
            recent_welcomes,
            pending_qr_tokens,
            expected_welcome_owners,
            pending_invite_offers,
            unverified_owner_groups,
        }))
    }

    /// TASK-253: remove the pre-join journal row, if there is one. A row
    /// left behind is harmless: the next start finds its base moved.
    fn drop_prejoin_journal_row(&mut self, store: &min_store::Store) {
        if let Some(id) = self.prejoin_journal_row.take() {
            if let Err(e) = store.spool_delete(id) {
                tracing::warn!(spool_id = id, error = %e, "pre-join journal: spool_delete failed");
            }
        }
    }

    /// TASK-253: seal the snapshot a locked store refused to the spool and
    /// replace the previous journal row with it.
    fn journal_prejoin(
        &mut self,
        store: &min_store::Store,
        me: &PrivateIdentity,
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let blob = self
            .prejoin_blob()
            .ok_or_else(|| GroupRegistryError::Store("pre-join: no snapshot".into()))?;
        let rec = crate::spool::PrejoinSpoolRecord {
            base_version: self.prejoin_version,
            blob,
        };
        let sealed = crate::spool::seal_prejoin_to_self(me, &rec)
            .map_err(|e| GroupRegistryError::Store(format!("journal seal: {e}")))?;
        let id = store
            .spool_append(&sealed, now_ms)
            .map_err(|e| GroupRegistryError::Store(format!("journal spool_append: {e}")))?;
        self.drop_prejoin_journal_row(store);
        self.prejoin_journal_row = Some(id);
        self.prejoin_unjournaled = false;
        Ok(())
    }

    /// `F4-PREJOIN`: поднять снимок pre-join состояния. Строки нет (свежая
    /// установка) ⇒ `Ok(())` и пустое состояние — это обычный путь, а не
    /// ошибка. Запертый store на старте тоже не ошибка: узел поднимется без
    /// pre-join состояния, ровно как поднимался до персистентности.
    fn restore_prejoin(
        &mut self,
        me: &PrivateIdentity,
        store: &min_store::Store,
    ) -> Result<(), GroupRegistryError> {
        let row = match store.group_prejoin_load(&Self::prejoin_row_key(me)) {
            Ok(Some(row)) => {
                self.prejoin_version = row.version;
                row
            }
            Ok(None) => return Ok(()),
            Err(min_store::StoreError::Locked) => {
                tracing::debug!("pre-join снимок не читан: locked DEK");
                return Ok(());
            }
            Err(e) => {
                return Err(GroupRegistryError::Store(format!(
                    "group_prejoin_load: {e}"
                )))
            }
        };
        let snap = decode_prejoin_blob(&row.blob)?;

        if let Some(state) = snap.identity_state.as_deref() {
            self.identity = Some(Identity::restore_state(state)?);
        }
        self.pending_invites = snap
            .pending_invites
            .into_iter()
            .map(|(peer, inv)| ((peer, inv.group_id.clone()), inv))
            .collect();
        self.issued_keypackages = snap.issued_keypackages.into_iter().collect();
        // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: бюджет чеканок в снимок не
        // пишется (менять wire снимка ради него — дороже находки), но
        // отметки выдач в нём уже есть. Пересобираем окно из них, иначе
        // рестарт открывал бы полный бюджет поверх непустой очереди
        // `Identity`. Граница: выдачи, стёртые успешным join'ом до снимка,
        // так не восстановятся — их доля бюджета возвращается раньше срока.
        self.mint_window = {
            let mut w: Vec<i64> = self
                .issued_keypackages
                .values()
                .map(|kp| kp.minted_at_ms)
                .collect();
            w.sort_unstable();
            w.into()
        };
        self.outstanding_fanouts = snap.outstanding_fanouts.into_iter().collect();
        self.recent_welcomes = snap.recent_welcomes.into_iter().collect();
        self.pending_qr_tokens = snap.pending_qr_tokens.into_iter().collect();
        self.expected_welcome_owners = snap.expected_welcome_owners.into_iter().collect();
        self.pending_invite_offers = snap.pending_invite_offers.into_iter().collect();
        self.unverified_owner_groups = snap.unverified_owner_groups.into_iter().collect();

        tracing::info!(
            version = row.version,
            pending_invites = self.pending_invites.len(),
            issued_keypackages = self.issued_keypackages.len(),
            keypackages_in_pool = self.pending_keypackage_count(),
            "GROUP pre-join состояние восстановлено"
        );
        Ok(())
    }

    /// CreateGroup: создаёт MLS-группу с собой как owner'ом + save
    /// snapshot atomic'но + регистрирует pending_invites. Caller получает
    /// `group_id` и потом сам шлёт `build_kp_request` к каждому
    /// initial_member. Каждая группа имеет **свой** Identity (отдельный
    /// provider) — group-state живёт в `Session.identity`, не использует
    /// pre-join singleton.
    pub fn create_group(
        &mut self,
        me: &PrivateIdentity,
        initial_members: &[[u8; ADDRESS_LEN]],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        let group_identity = Identity::from_min_identity(me)?;
        let credential_pk = group_identity.credential_pubkey();
        // SEC-1 P1: owner = тот, кто создаёт группу = `me` (LXMF dest_hash).
        let owner_dest_hash = my_lxmf_dest_hash_for_owner(me);
        // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner binding goes into
        // the GroupContext, so every Welcome of this group names its owner
        // inside the bytes that openmls verifies, and no carrier has to.
        let session = Session::create_owned_group(group_identity, owner_dest_hash)?;
        let group_id = session.group_id_bytes();

        // Save-before-emit invariant: blob → mls_groups CAS expected=0.
        // F8 S1: пустая map (initial — invites ещё pending).
        let dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>> = HashMap::new();
        let blocked: BlockTable = BlockTable::new();
        // GROUP-ROLES S1: openness=Closed дефолт. The creator's
        // role is the owner binding the session carries.
        let openness = Openness::Closed;
        let mut entry = GroupEntry {
            session,
            credential_pk,
            persisted_version: 0,
            dest_hash_map,
            previous_membership: false,
            blocked,
            owner_dest_hash: Some(owner_dest_hash),
            openness,
            sole_voucher: None,
            unsaved: false,
            prior_unread: false,
            unjournaled: false,
            journal_row: None,
        };
        entry.save(&group_id, store, /* epoch = */ 0)?;
        self.groups.insert(group_id.clone(), entry);

        // Регистрируем pending-invite для каждого initial_member.
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        for member in initial_members {
            self.pending_invites.insert(
                (*member, group_id.clone()),
                PendingInvite {
                    group_id: group_id.clone(),
                    expires_at_ms,
                    last_kp_req_ms: now_ms,
                },
            );
        }

        let _ = now_ms; // mls_group_save_cas сам выставляет updated_at_ms

        Ok(group_id)
    }

    /// Incoming `min:kp_req`: вернуть KeyPackage поверх singleton-Identity.
    /// Свежий чеканится только для НОВОГО источника — повтор от того же
    /// получает ТОТ ЖЕ KP (`KP-REQ-NO-RATE-LIMIT`), иначе легитимный ретрай
    /// сам прокручивал бы пул. Private init-key оседает в
    /// `identity.provider.storage()` — будет нужен в `handle_welcome`.
    ///
    /// Одноразовость обеспечивает не `KeyPackageIn::validate` (replay он не
    /// отслеживает), а потребление приватной половины при `into_group`.
    pub fn handle_kp_request(
        &mut self,
        me: &PrivateIdentity,
        source: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<Vec<u8>, GroupRegistryError> {
        // `KP-REQ-NO-RATE-LIMIT`: повтор от ТОГО ЖЕ источника обязан получить
        // ТОТ ЖЕ KeyPackage.
        //
        // Записано это было как защита от спамера, но механизм оказался
        // штатным. `KP_REQ_RETRY_INTERVAL` = 5 с, и приглашающий повторяет
        // kp_req, пока не получит ответ. Один зависший инвайт — 12 запросов
        // в минуту, то есть **сам, без всякого атакующего**, прокручивает пул
        // `MAX_PENDING_KEY_PACKAGES` = 64 примерно за 5 минут. После этого
        // приватный init-key выданного нами KeyPackage'а вытеснен, приехавший
        // Welcome не декодируется, и приглашение умирает молча.
        //
        // Отсюда и лечение: не лимит на входе (он бы резал легитимный ретрай),
        // а память о том, что этому источнику уже выдано. Повтор становится
        // бесплатным — ни HPKE-keygen'а, ни подписи, ни новой записи в пуле.
        //
        // Запись живёт `PENDING_INVITE_TTL_MS` — ровно столько же, сколько
        // само приглашение, — и снимается на успешном join'е: openmls
        // потребляет приватную часть при вступлении, и отдавать после этого
        // ту же публичную половину значило бы отвечать заведомо мёртвым.
        //
        // TASK-225: и только пока приватная половина ещё у нас. Отказ от
        // приглашения и вытеснение из пула её освобождают, а memo ключуется
        // адресом спрашивавшего и о них не знает — без этой сверки повтор
        // получал бы KeyPackage, Welcome на который уже не откроется.
        if let Some(issued) = self.issued_keypackages.get(&source) {
            if now_ms.saturating_sub(issued.minted_at_ms) < PENDING_INVITE_TTL_MS
                && self.holds_issued_keypackage(&issued.bytes)
            {
                return Ok(issued.bytes.clone());
            }
        }
        // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: чеканка сверх пула не
        // «добавляет KeyPackage» — она **вытесняет самый старый приватный
        // init-key** (`min_ratchet::MAX_PENDING_KEY_PACKAGES`, вытеснение с
        // головы), то есть ровно тот, которым мы будем расшифровывать
        // приехавший Welcome. Memo выше делает бесплатным повтор от того же
        // адреса и потому закрывает лишь само-нанесённую форму отказа;
        // атакующий берёт числом РАЗНЫХ адресов, под каждым из которых свой
        // кап.
        //
        // Отсюда бюджет на окно, а не потолок на пул. Пул убывает ровно одним
        // способом — потреблением приватной половины на join'е
        // (`tests/group_kp_flood.rs::joining_returns_the_slot`: 1 → 0), — а
        // чеканка страннику, который нас никуда не приглашает, не
        // потребляется никогда: замер того же парка до правки давал 256
        // чеканок ⇒ пул 64 и 192 вытеснения, то есть непотреблённый слот
        // освобождало только вытеснение. Потолок на пул поэтому запирал бы
        // узел после 64 непотреблённых чеканок — приглашать нас стало бы
        // нельзя навсегда.
        //
        // Почему именно `MAX_PENDING_KEY_PACKAGES` чеканок за
        // `PENDING_INVITE_TTL_MS`: чтобы вытеснить нашу запись, нужно
        // `MAX_PENDING_KEY_PACKAGES` чеканок ПОСЛЕ неё, а вместе с ней самой
        // это на единицу больше бюджета того же окна. Пока приглашение живо
        // (его TTL — то же окно), вытеснить его нечем.
        //
        // Цена: 65-й РАЗНЫЙ приглашающий за час не получит KeyPackage'а и
        // повторит позже. Отказ обслужить нового лучше, чем молча убить уже
        // висящее приглашение, о смерти которого не узнают обе стороны.
        self.mint_window
            .retain(|minted| now_ms.saturating_sub(*minted) < PENDING_INVITE_TTL_MS);
        if self.mint_window.len() >= min_ratchet::MAX_PENDING_KEY_PACKAGES {
            return Err(GroupRegistryError::Registry(format!(
                "kp_req от {}: бюджет чеканок исчерпан ({} за окно) —                  отказ, чтобы не вытеснить живое приглашение",
                hex::encode(source),
                self.mint_window.len(),
            )));
        }
        let identity = self.ensure_identity(me)?;
        let bytes = identity.keypackage()?;
        self.mint_window.push_back(now_ms);
        self.issued_keypackages.insert(
            source,
            IssuedKeyPackage {
                bytes: bytes.clone(),
                minted_at_ms: now_ms,
            },
        );
        Ok(bytes)
    }

    /// Incoming `min:kp_resp` от source_hash. Lookup pending-invite (если
    /// нет — silent drop, forge-protection: атакер не может форс'ить
    /// add_member без существующего pending). Match → add_member → save_cas
    /// новой epoch'и → выдать Welcome.
    pub fn handle_kp_response(
        &mut self,
        source: [u8; ADDRESS_LEN],
        kp_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Option<HandleKpRespOut>, GroupRegistryError> {
        // `PENDING-INVITE-KEYED-BY-PEER-ONLY`: `kp_resp` не несёт `group_id`
        // в wire, поэтому у одного адреса с двумя живыми приглашениями
        // выбирать всё равно приходится нам. Берём старшее по сроку — то,
        // чей `kp_req` ушёл раньше; второе остаётся висеть, и его дотолкает
        // штатный ретрай `pending_invites_due`. Прежний код брал не «старшее»,
        // а «единственное уцелевшее», потому что второе приглашение первое
        // затирало.
        let Some(key) = self
            .pending_invites
            .iter()
            .filter(|((peer, _), _)| *peer == source)
            .min_by_key(|((_, gid), inv)| (inv.expires_at_ms, gid.as_slice()))
            .map(|(k, _)| k.clone())
        else {
            return Ok(None);
        };
        let pending = self
            .pending_invites
            .remove(&key)
            .expect("ключ только что получен из этой же карты");
        let entry = self.groups.get_mut(&pending.group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "kp_resp matched pending для group_id={} но group отсутствует",
                hex::encode(&pending.group_id)
            ))
        })?;

        // M2: the right to invite is checked again when the Add is built.
        // The pending invite was registered earlier, and a demotion may have
        // arrived since; an Add that members and the newcomer refuse would
        // move our epoch alone.
        let invite_role = entry.own_invite_role();
        if !can(invite_role, Action::Invite, None, entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(&pending.group_id),
                action: Action::Invite,
                actor_role: invite_role,
                target_role: None,
            });
        }

        // F6 S2: snapshot existing-членов ДО add_member (исключает self
        // и ещё-не-добавленного нового — это и есть аудитория Commit
        // fan-out'а). Для F4 (initial add) список пустой.
        let existing_members_credentials = entry.session.other_members_credentials();

        // add_member сам merge'ит pending commit (min_ratchet:412-414) ⇒
        // epoch инкрементируется (F4 initial → 1; F6 S2 add-to-existing
        // → N+1 от текущей epoch'и).
        // The committer's authority is the registry every member
        // and the newcomer read; the leaf carries nothing for it.
        //
        // The size check runs before the merge: an Add whose Welcome or
        // Commit the carrier refuses must not move our epoch (see
        // `GroupRegistryError::InviteTooLarge`).
        let welcome_cap = min_lxmf::MAX_WELCOME_CARRIED_BYTES;
        let commit_cap = min_lxmf::MAX_COMMIT_CARRIED_BYTES;
        let added = entry.session.add_member_within(
            kp_bytes,
            usize::try_from(welcome_cap).unwrap_or(usize::MAX),
            usize::try_from(commit_cap).unwrap_or(usize::MAX),
        );
        let WelcomeArtifacts { welcome, commit } = match added {
            Err(RatchetError::AddTooLarge {
                welcome_len,
                commit_len,
            }) => {
                let refused = if welcome_len as u64 > welcome_cap {
                    min_lxmf::GroupMetaTooLarge::Welcome {
                        len: welcome_len,
                        cap: welcome_cap,
                    }
                } else {
                    min_lxmf::GroupMetaTooLarge::Commit {
                        len: commit_len,
                        cap: commit_cap,
                    }
                };
                return Err(GroupRegistryError::InviteTooLarge {
                    group_id: pending.group_id,
                    refused,
                });
            }
            other => other?,
        };
        let new_epoch = entry.session.current_epoch();

        // F6 S3: cred нового члена = set-diff (after_add \ before_add).
        // before_add = existing_members_credentials (snapshot выше);
        // after_add включает новый. Owner запишет outstanding{Welcome}
        // для этого cred'а.
        let after_add = entry.session.other_members_credentials();
        let new_member_credential = after_add
            .into_iter()
            .find(|c| !existing_members_credentials.contains(c))
            .ok_or_else(|| {
                GroupRegistryError::Registry(
                    "new member credential not found after add_member".into(),
                )
            })?;

        // F8 S1: запомнить (sender dest_hash → new_member credential)
        // ДО save_cas, чтобы persist отражал актуальную map. Owner-only
        // путь: только тот, кто handle_kp_response делает, накапливает map.
        entry
            .dest_hash_map
            .insert(source, new_member_credential.clone());
        entry.save(&pending.group_id, store, new_epoch)?;

        Ok(Some(HandleKpRespOut {
            group_id: pending.group_id,
            welcome_bytes: welcome,
            commit_bytes: commit,
            existing_members_credentials,
            new_epoch,
            new_member_credential,
        }))
    }

    /// Incoming `min:mls_welcome`: join through the pre-join singleton
    /// Identity (it holds the private init keys) → `Session::join_owned_group`
    /// → save_cas.
    ///
    /// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the group owner is read from the
    /// owner binding (`0xFF4D`) in the verified GroupContext and nowhere else.
    /// The join is refused when the Welcome has no binding, when its signer is
    /// neither the owner the binding names nor a key the role registry lets
    /// invite (F1a), or when a QR pin names
    /// another inviter (TOFU). `_inviter_dest_hash` is ignored: a carrier
    /// cannot name the owner, and the argument stays only for the existing
    /// test call sites.
    pub fn handle_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        _inviter_dest_hash: Option<[u8; ADDRESS_LEN]>,
        store: &mut min_store::Store,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        self.join_welcome(me, welcome_bytes, store)
    }

    fn join_welcome(
        &mut self,
        me: &PrivateIdentity,
        welcome_bytes: &[u8],
        store: &mut min_store::Store,
    ) -> Result<HandleWelcomeOut, GroupRegistryError> {
        // `F4-MULTI-GROUP-IDENTITY` + `WELCOME-IDENTITY-BURN`: join получает
        // КОПИЮ pre-join identity, а не сам singleton.
        //
        // `take()` здесь означал две разные поломки одного корня. Успешный
        // join уносил провайдер со ВСЕМИ приватными init-key выданных
        // KeyPackage'ей ⇒ второе, перекрывающееся приглашение приходило к
        // пустой identity и отвергалось навсегда (приглашающий при этом уже
        // провернул epoch и считал нас членом). А `?` ниже ронял identity и
        // при ОШИБКЕ тоже ⇒ любой отвергнутый Welcome — например чужой,
        // не прошедший проверку «от создателя группы», — обнулял все
        // in-flight приглашения узла разом.
        //
        // Оба исхода молчаливые, поэтому копия, а не take.
        let identity = self.ensure_identity(me)?.try_clone()?;
        let credential_pk = identity.credential_pubkey();

        let (session, provenance) = Session::join_owned_group(identity, welcome_bytes)?;

        // `KP-MINT-UNBOUNDED` (GC-половина): Welcome разобрался ⇒ его init-key
        // потрачен по MLS-семантике, и держать его дальше незачем ни по памяти,
        // ни по forward-secrecy. openmls удаляет востребованный KeyPackage сам,
        // но в том провайдере, который получил join — а получает join **копия**
        // (см. выше). В singleton'е запись поэтому оставалась навсегда: до
        // `4e8e8bb` её уносил `take()`, то есть чистка была побочным эффектом,
        // а теперь её надо делать явно.
        //
        // Делаем это ДО проверок ниже: если join состоялся, ключ израсходован
        // независимо от того, примем мы группу или отвергнем её как чужую.
        if let Some(id) = self.identity.as_ref() {
            match id.forget_welcome_keypackages(welcome_bytes) {
                Ok(freed) => {
                    tracing::debug!(freed, "kp-cap: освобождены KeyPackage'и после join")
                }
                Err(e) => tracing::warn!(error = ?e, "kp-cap: forget_welcome_keypackages failed"),
            }
        }

        // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner comes from the
        // binding in the GroupContext, which openmls has checked against the
        // tree and the GroupInfo signature. No carrier field takes part, so
        // every copy of these bytes — the owner's burst, a relay forward, a
        // member's bare copy — yields the same owner.
        let binding = provenance.binding;
        let owner_dest = binding.owner_dest;
        // F1a (M1): the Welcome must be signed by the owner the
        // binding names, or by a key the group's role registry lets invite.
        // A member holding a newcomer's KeyPackage can add him in his own
        // session, and the GroupContext he inherits still names the real
        // owner; only the signer and what `F` gives it tell the two apart.
        // Members applying the same Add compute the same role
        // (`INVITE-AUTHORITY-ONE-PREDICATE`); a closed group is the strictest
        // reading of openness. The leaf-0 check M1 replaced also trusted
        // whoever sat in leaf 0 after the creator was removed
        // (`owner_pin_does_not_drift_after_creator_removal`).
        let signer = provenance.signer_signature_key.as_slice();
        let newcomer_ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let roles = session.group_roles();
        let inviter = if signer == binding.sign_pub.as_slice() {
            owner_dest
        } else {
            SigningKey::try_from(signer)
                .ok()
                .zip(roles.as_ref())
                .filter(|(key, roles)| {
                    can(
                        node_role(roles.role_of_key(key)),
                        Action::Invite,
                        None,
                        newcomer_ctx,
                    )
                })
                .and_then(|(key, roles)| roles.dest_of_key(&key))
                .ok_or_else(|| {
                    GroupRegistryError::Registry(
                        "welcome signer is neither the owner named by the owner binding \
                         nor an inviter by the role registry"
                            .into(),
                    )
                })?
        };
        let group_id = session.group_id_bytes();
        // GROUP-ROLES S6b, moved here from `accept_welcome`: a newcomer who
        // scanned an inviter's QR accepts only a Welcome from that inviter —
        // the owner, or since M2 the admin whose certificate signed it. Without
        // an active pin any inviter is accepted (residual R5: a KeyPackage
        // holder can still invite into a group of his own).
        //
        // `GROUP-FABRICATED-IN-OWNERS-NAME`: the pin is the signing key and
        // the group id from the QR, not the address alone. The address the
        // binding names is not tied to the key it names — Mallory, holding
        // this node's KeyPackage, builds a group whose binding pairs his own
        // key with Alice's address, and an address-only pin converges on it.
        // The signer here is the key that signed the GroupInfo, which openmls
        // has already checked against the tree, so comparing it with the key
        // read off Alice's screen is the whole fix.
        if !self.welcome_owner_allowed(&inviter, signer, &group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "welcome inviter {} / group {} does not match the QR pin \
                 (signing key {})",
                hex::encode(inviter),
                hex::encode(&group_id),
                hex::encode(signer),
            )));
        }
        // `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: the `(dest_hash → credential)`
        // pairs a joiner learns first-hand. The owner's halves come from the
        // verified binding, a role holder's from the registry entry `F` keeps,
        // and the credential equals the signature key in an owned group (R6,
        // enforced by `join_owned_group`). Ordinary members are resolved later
        // through the announce-verified `path_table`
        // (`learn_member_credentials`).
        let mut dest_hash_map: HashMap<[u8; ADDRESS_LEN], Vec<u8>> = HashMap::new();
        dest_hash_map.insert(owner_dest, binding.sign_pub.to_vec());
        if let Some(roles) = &roles {
            for entry in roles.co_owners().iter().chain(roles.admins()) {
                if entry.subject_dest != owner_dest {
                    dest_hash_map.insert(entry.subject_dest, entry.subject_key.to_vec());
                }
            }
        }

        // Welcome в группу, в которой мы уже состоим, отвергаем.
        //
        // Раньше это держалось само собой и по неправильной причине: join
        // сжигал identity, поэтому повторный Welcome просто не расшифровывался
        // после первого. Теперь identity переживает join (см. выше), и
        // использованный init-key остаётся в singleton'е — значит старый
        // Welcome, приехавший повторно, снова прошёл бы join и `insert`
        // ниже перезаписал бы активную запись состоянием на epoch'е
        // вступления, то есть откатил бы группу назад. Дедуп
        // `recent_welcomes` ловит это лишь в окне 5 минут.
        //
        // F9 rejoin не задет: `leave_group` убирает группу из `self.groups`
        // (tombstone остаётся только в store), поэтому после выхода
        // повторное вступление по новому Welcome проходит.
        if self.groups.contains_key(&group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "welcome для группы {}, в которой мы уже состоим — отвергнут \
                 (rollback-protection)",
                hex::encode(&group_id)
            )));
        }

        // F4 initial join → epoch 1. F6 add-to-existing → epoch N (Carol
        // joins на текущей epoch'е Alice'а после её add_member). НЕ
        // hard-code 1 — берём из session.
        let joined_epoch = session.current_epoch();

        let blocked: BlockTable = BlockTable::new();
        // GROUP-ROLES S1: openness=Closed дефолт.
        let openness = Openness::Closed;
        // Until another leaf confirms this epoch, only the inviter
        // vouches for the group. A group of the inviter and us has nobody
        // else who could, so there is nothing to wait for.
        let sole_voucher = session
            .other_members_credentials()
            .iter()
            .any(|cred| cred.as_slice() != signer)
            .then(|| signer.to_vec());

        // F9: rejoin-aware save. Если row уже есть (мы ранее покидали группу
        // через leave_group → tombstone с prev=true), то новый Welcome
        // должен (a) использовать current version как expected (rollback-
        // protection) и (b) sticky preserve `previous_membership`. Если row
        // нет (fresh-join) — expected=0, prev=false. `prior_unread` makes the
        // save read that row; on a locked store both the read and the write
        // wait for unlock (TASK-252), and the join reports a fresh join.
        let mut entry = GroupEntry {
            session,
            credential_pk,
            persisted_version: 0,
            dest_hash_map,
            previous_membership: false,
            blocked,
            owner_dest_hash: Some(owner_dest),
            openness,
            sole_voucher,
            unsaved: false,
            prior_unread: true,
            unjournaled: false,
            journal_row: None,
        };
        entry.save(&group_id, store, joined_epoch)?;
        let previous_membership = entry.previous_membership;
        self.groups.insert(group_id.clone(), entry);
        // GROUP-ROLES S6b: the join consumed the QR pin (one-shot, mirror of
        // pending_invites). No-op for a join without a pin.
        self.consume_expected_welcome_owner(&inviter);

        // `KP-REQ-NO-RATE-LIMIT`: вступление ПОТРЕБИЛО один из выданных нами
        // KeyPackage'ей — openmls удаляет его приватную часть. Отдать после
        // этого ту же публичную половину повторно значило бы отвечать
        // заведомо мёртвым: Welcome по ней уже не расшифруется.
        //
        // Снимаем всю память о выдачах, а не запись конкретного источника:
        // какой именно KeyPackage потреблён, здесь неизвестно (Welcome
        // ссылается на его хеш, а мы храним выдачи по адресу спрашивавшего).
        // Цена ошибки в другую сторону —
        // мёртвое приглашение; цена этой блунтности — по одной лишней чеканке
        // на каждого ещё ожидающего приглашающего, то есть единицы.
        self.issued_keypackages.clear();

        Ok(HandleWelcomeOut {
            group_id,
            previous_membership,
        })
    }

    /// GROUP-FS F10 S4: сгенерить новый QR-invite token для существующей
    /// группы. Owner-side. Token = 32 байта `OsRng`; expiry =
    /// `now_ms + PENDING_INVITE_TTL_MS` (1h, mirror pending_invites).
    /// Возвращает token bytes; caller (FFI) показывает QR-код
    /// `min://invite?gid=…&inviter=<self>&token=<token-hex>`.
    /// `Err` ⇒ unknown group_id (UI получит `Failed`).
    pub fn generate_invite_token(
        &mut self,
        group_id: &[u8],
        now_ms: i64,
    ) -> Result<[u8; 32], GroupRegistryError> {
        use rand::Rng;
        if !self.groups.contains_key(group_id) {
            return Err(GroupRegistryError::Registry(format!(
                "unknown group_id={}",
                hex::encode(group_id)
            )));
        }
        let mut token = [0u8; 32];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut token);
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.pending_qr_tokens.insert(
            token,
            PendingQrToken {
                group_id: group_id.to_vec(),
                expires_at_ms,
            },
        );
        Ok(token)
    }

    /// GROUP-FS F10 S4: consume QR-invite token (one-shot). Lookup в
    /// `pending_qr_tokens`; если найден и не expired → удалить + вернуть
    /// `Some(group_id)`. Иначе → `None` (unknown / expired / уже consumed).
    /// Caller (node.rs handler `min:qr_invite`) при `Some` триггерит
    /// AddGroupMember(source_hash) стандартным kp_req-flow.
    pub fn consume_invite_token(&mut self, token: &[u8], now_ms: i64) -> Option<Vec<u8>> {
        if token.len() != 32 {
            return None;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(token);
        let entry = self.pending_qr_tokens.remove(&key)?;
        if entry.expires_at_ms < now_ms {
            return None; // expired ⇒ consumed via removal, не возвращаем gid
        }
        Some(entry.group_id)
    }

    /// Количество активных pending QR-tokens (тесты + диагностика).
    pub fn pending_qr_token_count(&self) -> usize {
        self.pending_qr_tokens.len()
    }

    /// GROUP-FS F6 S2: зарегистрировать pending-invite для add-to-existing-
    /// group flow. `Err` ⇒ unknown group_id либо нет права Invite (UI получит
    /// `Failed`).
    ///
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: прежний докстринг обещал, что
    /// «caller уже проверил, что мы owner/admin группы» — **не проверял
    /// никто**. Право Invite поднималось только у получателей Add-commit'а
    /// (`apply_commit_gated`), то есть рядовой член успевал разослать kp_req,
    /// дождаться kp_resp и провернуть у себя epoch, который затем отвергали
    /// все. Теперь право спрашивается там же, где действие начинается.
    pub fn register_pending_invite(
        &mut self,
        // Our role is what `F` gives our leaf key.
        _me: &PrivateIdentity,
        group_id: &[u8],
        target_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<(), GroupRegistryError> {
        let Some(entry) = self.groups.get(group_id) else {
            return Err(GroupRegistryError::Registry(format!(
                "unknown group_id={}",
                hex::encode(group_id)
            )));
        };
        // Members and the newcomer authorize our Add by what `F`
        // gives our key, so that is the role checked here.
        let actor_role = entry.own_invite_role();
        if !can(actor_role, Action::Invite, None, entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::Invite,
                actor_role,
                target_role: None,
            });
        }
        let expires_at_ms = now_ms.saturating_add(PENDING_INVITE_TTL_MS);
        self.pending_invites.insert(
            (target_hash, group_id.to_vec()),
            PendingInvite {
                group_id: group_id.to_vec(),
                expires_at_ms,
                last_kp_req_ms: now_ms,
            },
        );
        Ok(())
    }

    /// GROUP-FS F6 S2: incoming `min:mls_commit`. Pre-parse group_id из
    /// commit-bytes (без provider state) → lookup сессии. Если нет —
    /// `Ok(None)` (silent drop: либо для другой группы, либо stale).
    /// Если есть — `Session::apply_commit` (продвинуть epoch) + save_cas
    /// нового snapshot'а.
    ///
    /// Forge-protection: SEC-5 strip уже отбросил unverified commit на
    /// уровне `LxmfOutcome::from_parsed`. OpenMLS `process_message`
    /// внутренне проверяет sender-signature (Ed25519 credential)
    /// + epoch + position.
    ///
    /// **HUNT-C2 authz:** MLS сам ролей не несёт (RFC 9750) ⇒ `process_message`
    /// подтверждает лишь ЧТО commit подписан валидным членом, но НЕ вправе ли
    /// он менять состав. Без гейта любой член мог бы добавить/удалить кого
    /// угодно. Здесь `actor_dest`/`actor_identity` (LXMF-отправитель commit'а,
    /// mirror `apply_member_block`) резолвятся в роль (owner-pin → `F` над
    /// состоянием ДО commit'а → дефолт `Member`), и через [`Session::apply_commit_gated`] каждое
    /// Add-/Remove-действие проверяется `can`-матрицей ДО merge. Self-действия
    /// (rotate own key = update-only; self-leave = removed == committer)
    /// проходят всегда.
    ///
    /// Every role the gate reads is `F` over the pre-commit
    /// state, which every member and the newcomer hold alike, and a commit
    /// that touches the registry is judged by `V` inside the ratchet.
    ///
    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: отказ гейта — **не** silent drop.
    /// Commit, не легший по восстановимой причине (роль актора до нас ещё не
    /// доехала / его epoch больше нашего), уходит в очередь отложенных и
    /// перепрогоняется на каждый следующий входящий commit — до неподвижной
    /// точки. Прежняя редакция байты выбрасывала, и пропущенное звено линейной
    /// MLS-цепочки делало ВСЁ последующее неприменимым навсегда. Наружу
    /// возвращается epoch ПОСЛЕДНЕГО применённого commit'а, то есть один
    /// вызов может поднять нас сразу на несколько ступеней.
    ///
    /// Роль цели Remove резолвится credential→dest_hash через
    /// `dest_hash_map`; на sparse-map (welcomed-member) неизвестная цель =
    /// `Member` — actor-гейт всё равно держит (Member не имеет `Kick`), но
    /// иерархия admin↔owner на Remove = residual: карта неполна ровно для
    /// тех, кто ещё не анонсировался.
    ///
    /// `GROUP-COMMIT-GATE-BLIND-TO-SELF-ROLE`: **собственная пара узла в
    /// `dest_hash_map` не лежит никогда** (все её источники кладут ЧУЖИЕ
    /// credential'ы), поэтому commit, удаляющий НАС, падал в ветку «цель
    /// неизвестна» и резолвился как `Member` — а `can(Admin, Kick, Member)`
    /// истинно, то есть Admin выкидывал Owner'а из его же группы, и владелец
    /// сам себе это применял. Свою роль берём у себя (`me` → `effective_role`),
    /// а не из карты чужих.
    ///
    /// `actor_sign_pub` is the LXMF sender's announce-verified
    /// Ed25519 key. A commit lands only when its MLS committer signed with
    /// that key, so the role read for the actor is the committer's own.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_commit_for_group(
        &mut self,
        // Kept for the callers; the gate reads roles off the state.
        _me: &PrivateIdentity,
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        store: &mut min_store::Store,
        now_ms: i64,
    ) -> Result<Option<HandleCommitOut>, GroupRegistryError> {
        let entry_pre = min_ratchet::peek_group_id(commit_bytes)
            .ok()
            .and_then(|group_id| self.groups.get(&group_id));
        let holders_pre = entry_pre.map(GroupEntry::role_holders);
        let unvouched_pre = entry_pre.is_some_and(|entry| entry.sole_voucher.is_some());
        let step = self.apply_commit_once(
            commit_bytes,
            actor_dest,
            actor_identity,
            actor_sign_pub,
            store,
        )?;
        let (group_id, applied_now) = match step {
            CommitStep::Dropped => return Ok(None),
            CommitStep::Past(group_id, epoch) => {
                return Err(GroupRegistryError::PastEpoch { group_id, epoch })
            }
            CommitStep::Applied(out) => (out.group_id.clone(), Some(out)),
            CommitStep::Deferred(group_id) => {
                self.deferred_by_future_epoch += 1;
                self.defer_commit(
                    &group_id,
                    commit_bytes,
                    actor_dest,
                    actor_identity,
                    actor_sign_pub,
                    now_ms,
                );
                (group_id, None)
            }
        };
        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: любое движение — применённый commit
        // ЛИБО новая отложенная запись — повод перепрогнать очередь. Второе
        // не лишнее: недостающее знание (роль актора) могло доехать между
        // отказом и этим пакетом, и тогда очередь размотается именно здесь.
        let drained = self.drain_deferred(&group_id, store);
        // Наружу отдаём ПОСЛЕДНЮЮ epoch'у: caller эмитит по ней
        // `GroupCommitApplied` и по ней же перепрогоняет буфер app-msg'ей.
        let mut out = drained.or(applied_now);
        if let (Some(out), Some(pre)) = (out.as_mut(), holders_pre.as_ref()) {
            if let Some(entry) = self.groups.get(&out.group_id) {
                out.role_changes = role_diff(pre, &entry.role_holders());
                out.vouched = unvouched_pre && entry.sole_voucher.is_none();
            }
        }
        Ok(out)
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: одна попытка применить commit, без
    /// очереди отложенных. Разделение нужно, чтобы `drain_deferred` мог
    /// звать ту же логику, не уходя в рекурсию.
    fn apply_commit_once(
        &mut self,
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        // Roles are read off the group state, not the sender's
        // address; kept so the deferred replay passes the same actor.
        _actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        store: &mut min_store::Store,
    ) -> Result<CommitStep, GroupRegistryError> {
        let group_id = match min_ratchet::peek_group_id(commit_bytes) {
            Ok(g) => g,
            Err(_) => return Ok(CommitStep::Dropped), // malformed → silent drop
        };
        let Some(entry) = self.groups.get_mut(&group_id) else {
            return Ok(CommitStep::Dropped); // не наша группа / stale
        };

        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: commit из будущего. MLS-цепочка
        // линейна, поэтому пропущенное звено делает следующий commit
        // неприменимым НАВСЕГДА — и до этой правки его тут же выбрасывали.
        // Epoch читается из публичной шапки, до всякой обработки.
        if let Ok(commit_epoch) = min_ratchet::peek_epoch(commit_bytes) {
            if commit_epoch > entry.session.current_epoch() {
                tracing::debug!(
                    group = %hex::encode(&group_id),
                    commit_epoch,
                    our_epoch = entry.session.current_epoch(),
                    "ROLE-CHANGE-FANOUT-NO-RESYNC: commit из будущего — откладываем",
                );
                return Ok(CommitStep::Deferred(group_id));
            }
            // TASK-259: a commit below our epoch is one we are past. Caught
            // before `process_message`, so no epoch secret is spent on it
            // and no snapshot is needed to roll it back.
            if commit_epoch < entry.session.current_epoch() {
                let epoch = entry.session.current_epoch();
                return Ok(CommitStep::Past(group_id, epoch));
            }
        }

        // The committer's role is `F` over the state the commit
        // applies to — computed from the session before the gate, never from
        // anything that travels separately. The owner pin still answers for
        // the binding owner's own leaf where the group has no registry.
        let ctx = entry.ctx();
        let roles_pre = entry.session.group_roles();
        let owner_sign_pub = entry.session.owner_binding().map(|b| b.sign_pub);
        let role_of_pre = |key: &[u8]| -> Role {
            let Ok(key) = SigningKey::try_from(key) else {
                return Role::Member;
            };
            match &roles_pre {
                Some(roles) => node_role(roles.role_of_key(&key)),
                None if owner_sign_pub == Some(key) => Role::Owner,
                None => Role::Member,
            }
        };
        // The gate closure owes `apply_commit_gated` a bool, so the
        // reason travels out here.
        let mut refusal: Option<CommitRefusal> = None;
        let gate = |info: &min_ratchet::CommitAuthInfo| {
            // A commit lands only from its own committer. Otherwise
            // whoever forwards a commit could be taken for its author. No
            // honest path forwards another node's commit: each
            // `min:mls_commit` is sent by its committer, and a deferred
            // commit keeps its sender. An external commit has no member
            // signature key and never matches.
            if info.committer_signature_key.as_slice() != actor_sign_pub.as_slice() {
                refusal = Some(CommitRefusal::SignerIsNotSender);
                return false;
            }
            // Credentials are signature keys in an owned group (design R6),
            // so a removed credential is read by the same `F`.
            match authorize_commit(
                info,
                role_of_pre(&info.committer_signature_key),
                ctx,
                role_of_pre,
                owner_sign_pub.as_ref().map(|key| key.as_slice()),
            ) {
                Ok(()) => true,
                Err(why) => {
                    refusal = Some(why);
                    false
                }
            }
        };

        // `ROLE-CHANGE-FANOUT-NO-RESYNC`: снимок ДО обработки. Докблок
        // `apply_commit_gated` обещает «отказ ДО merge ⇒ группа не мутирована»,
        // и про саму группу это правда — но `process_message` до гейта уже
        // съел секрет эпохи ради forward secrecy. Замер: второй заход на те же
        // байты даёт `The requested secret was deleted to preserve forward
        // secrecy`, то есть без отката отвергнутый commit становится
        // неприменимым НАВСЕГДА — даже когда роль актора наконец доедет.
        // Цена — одна лишняя сериализация на commit; commit'ы редки.
        let pre_gate = entry.session.snapshot()?;
        if let Err(why) = entry.session.apply_commit_gated(commit_bytes, gate) {
            // The rollback belongs to EVERY refusal, not to the
            // gate's alone. `apply_commit_gated` hands the bytes to
            // `process_message` before it can decide anything, so by the time
            // any of its errors is raised the epoch secret is already gone.
            // Замер (`group_refusal_outside_the_gate`): commit, накрывающий
            // proposal по ссылке, которого у узла ещё нет, отвергается
            // `The proposal queue is missing a proposal for the commit`, и
            // гейт при этом НЕ запускается вовсе — то есть отказ бывает и
            // раньше гейта, не только позже. Под откатом те же байты ложатся,
            // без отката не ложатся никогда.
            //
            // Счёт рассмотренного — все варианты `RatchetError` (пересчёт
            // 2026-09-25). На `process_message` или позже из
            // `apply_commit_gated` поднимаются `Library`,
            // `MissingOwnerBinding`, `MalformedOwnerBinding`,
            // `CredentialNotSignatureKey`, `ForbiddenLeafExtension`,
            // `RegistryDenied`, `UnsupportedContent` и `Unauthorized`.
            // Откатывался ровно один. `Codec` и `UnexpectedBody` поднимаются
            // до `process_message`, и для них откат — no-op, а не лишнее
            // действие; `DegenerateX` и `OfflineEnvelope` отсюда не
            // достижимы.
            //
            // Не удался откат ⇒ повторить байты нечем, честнее забыть.
            let rolled_back = match Session::from_snapshot(&pre_gate) {
                Ok(session) => {
                    entry.session = session;
                    true
                }
                Err(e) => {
                    tracing::warn!(
                        group = %hex::encode(&group_id),
                        error = ?e,
                        "ROLE-CHANGE-FANOUT-NO-RESYNC: откат сессии не удался — commit забыт",
                    );
                    false
                }
            };
            if !matches!(why, RatchetError::Unauthorized) {
                // Отказ ВНЕ гейта. Таксономия §6.5 определена над
                // причиной отказа гейта, а гейт здесь мог и не запускаться,
                // поэтому очередь отложенных такой отказ не занимает: откат —
                // это не «положить в очередь». Байты вернутся повторным
                // fan-out'ом (`tick_outstanding`), и теперь им есть куда лечь.
                tracing::warn!(
                    group = %hex::encode(&group_id),
                    actor = %hex::encode(actor_dest),
                    error = ?why,
                    rolled_back,
                    "TASK-127: commit отвергнут вне гейта — сессия откачена",
                );
                return Err(GroupRegistryError::Ratchet(why));
            }
            tracing::warn!(
                group = %hex::encode(&group_id),
                actor = %hex::encode(actor_dest),
                refusal = ?refusal,
                "HUNT-C2: входящий commit отклонён — актор не вправе Add/Remove",
            );
            // Every refusal is final — the role is a function of
            // the state the commit applies to, and no later packet changes
            // that state for these bytes (see [`CommitRefusal`]).
            return Ok(CommitStep::Dropped);
        }
        let new_epoch = entry.session.current_epoch();
        // A commit that landed is signed by its committer,
        // so any committer but the inviter confirms the group.
        if entry
            .sole_voucher
            .as_deref()
            .is_some_and(|voucher| voucher != actor_sign_pub.as_slice())
        {
            entry.sole_voucher = None;
        }

        entry.save(&group_id, store, new_epoch)?;

        Ok(CommitStep::Applied(HandleCommitOut {
            group_id,
            new_epoch,
            role_changes: Vec::new(),
            vouched: false,
        }))
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: положить commit в очередь отложенных.
    /// Дубль тех же байт не занимает второго места (повтор fan-out'а —
    /// штатное событие, см. `tick_outstanding`).
    ///
    /// Очередь не вытесняет **по актору**. Полная корзина эпохи
    /// ([`DEFERRED_COMMITS_PER_EPOCH_MAX`]) и полная очередь группы
    /// ([`DEFERRED_COMMITS_PER_GROUP_MAX`]) отказывают новоприбывшему (с одним
    /// исключением — [`make_room_for`]: запись ниже самой дальней
    /// вытесняет самую дальнюю) — тот же
    /// размен, что уже выбран в дереве для чеканок KeyPackage'ей
    /// (`handle_kp_request`): отказать новому дешевле, чем молча убить живое.
    ///
    /// Почему вытеснение пришлось снять целиком, а не починить выбор жертвы.
    /// Прежнее лечение вытесняло запись самого многочисленного актора, но честная
    /// цепочка — это по построению самый длинный прогон одного коммиттера,
    /// поэтому «самый многочисленный» указывал ровно на неё. Замеры
    /// (`group_deferred_queue_sybil`, обе руки красные до этой правки):
    /// 11 разных членов по одной записи — цепочка из трёх звеньев стирается
    /// целиком (Carol 15 → 15); 8 подделок с эпохой выше нашей, каждая под
    /// своей свежей identity, — то же самое (Carol 4 → 4), и на epoch-ветке
    /// identity не стоит ничего: эпоха читается из публичной шапки ДО всякой
    /// проверки, гейт не запускается, проверка коммиттера отправителя с листом не
    /// связывает. Кандидат «вытеснять самую дальнюю эпоху» опровергнут той же
    /// сценой: он роняет и звенья E+1/E+2 честной цепочки, и зелёную руку
    /// прежнего лечения (Carol 4 → 5 вместо 4 → 7).
    ///
    /// Квота на эпоху — не украшение при отказе, а то, что мешает залпу с
    /// ОДНОЙ эпохи занять всю очередь; звенья цепочки живут каждое в своей.
    /// Кого она запирает, а кого нет, — [`DEFERRED_COMMITS_PER_EPOCH_MAX`].
    ///
    /// Внутри корзины по-прежнему выигрывает пришедший первым, но
    /// теперь только на [`DEFERRED_COMMIT_HOLD_MS`]: запись, продержавшая
    /// слот дольше окна, уступает его новоприбывшему (`make_room_for`).
    /// Атакующий, занявший корзину ДО честного звена, держит её одно окно, а
    /// не пока жертва не сойдёт с эпохи; повтор fan-out'а после окна ложится
    /// (`an_attacker_holding_a_link_bucket_yields_it_after_the_window`).
    ///
    /// Цена и остаток (рассуждение, `UNCONFIRMED`): окно режет в обе
    /// стороны — честная запись, прождавшая дольше окна, тоже уступает слот
    /// под давлением и возвращается только повтором fan-out'а; атакующий,
    /// который шлёт новую подделку в каждую освободившуюся корзину, выигрывает
    /// гонку у повтора с каденсом [`OUTSTANDING_RETRY_MIN_MS`].
    fn defer_commit(
        &mut self,
        group_id: &[u8],
        commit_bytes: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        actor_sign_pub: &[u8; ED25519_PUB_LEN],
        now_ms: i64,
    ) {
        // Fail-closed: эпоху не прочитали — квоту посчитать нечем, а слот
        // выдать по неизвестному ключу значит выдать его мимо квоты.
        let Ok(epoch) = min_ratchet::peek_epoch(commit_bytes) else {
            return;
        };
        let queue = self.deferred_commits.entry(group_id.to_vec()).or_default();
        if queue.iter().any(|d| d.commit_bytes == commit_bytes) {
            return;
        }
        if !make_room_for(queue, epoch, now_ms) {
            return;
        }
        queue.push_back(DeferredCommit {
            commit_bytes: commit_bytes.to_vec(),
            actor_dest: *actor_dest,
            actor_identity: *actor_identity,
            actor_sign_pub: *actor_sign_pub,
            epoch,
            deferred_at_ms: now_ms,
        });
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: прогнать очередь отложенных commit'ов
    /// **до неподвижной точки** — один применённый commit открывает дорогу
    /// следующему по цепочке, поэтому одного прохода мало.
    ///
    /// Возвращает исход ПОСЛЕДНЕГО применённого commit'а (`None` — очередь
    /// не сдвинулась). Записи, которые всё ещё не ложатся, остаются в
    /// очереди; те, что оказались мусором (`Dropped`) или упали ошибкой
    /// хранилища, выбывают — повторять их нечем.
    fn drain_deferred(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
    ) -> Option<HandleCommitOut> {
        let mut last: Option<HandleCommitOut> = None;
        while let Some(pending) = self.deferred_commits.remove(group_id) {
            let mut progressed = false;
            let mut leftover: VecDeque<DeferredCommit> = VecDeque::new();
            for deferred in pending {
                match self.apply_commit_once(
                    &deferred.commit_bytes,
                    &deferred.actor_dest,
                    &deferred.actor_identity,
                    &deferred.actor_sign_pub,
                    store,
                ) {
                    Ok(CommitStep::Applied(out)) => {
                        progressed = true;
                        last = Some(out);
                    }
                    Ok(CommitStep::Deferred(..)) => leftover.push_back(deferred),
                    // Its deliverer's retry, not this queue, gets the ack.
                    Ok(CommitStep::Dropped | CommitStep::Past(..)) => {}
                    Err(e) => {
                        tracing::warn!(
                            group = %hex::encode(group_id),
                            error = ?e,
                            "ROLE-CHANGE-FANOUT-NO-RESYNC: отложенный commit упал ошибкой — снят",
                        );
                    }
                }
            }
            if !leftover.is_empty() {
                self.deferred_commits.insert(group_id.to_vec(), leftover);
            }
            if !progressed {
                break;
            }
        }
        if let Some(out) = &last {
            tracing::debug!(
                group = %hex::encode(group_id),
                new_epoch = out.new_epoch,
                still_deferred = self.deferred_count_for_group(group_id),
                "ROLE-CHANGE-FANOUT-NO-RESYNC: очередь отложенных размотана",
            );
        }
        last
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: сколько commit'ов группы ждут своего
    /// звена (тесты + диагностика).
    pub fn deferred_count_for_group(&self, group_id: &[u8]) -> usize {
        self.deferred_commits.get(group_id).map_or(0, |q| q.len())
    }

    /// GROUP-FS F8 S1: удалить члена из существующей группы.
    ///
    /// Цель задаётся LXMF `dest_hash`'ем, а MLS удаляет по credential'у, так
    /// что вся операция упирается в [`GroupEntry::dest_hash_map`]. Карту
    /// наполняет [`Self::handle_kp_response`] — то есть тот, кто приглашал. Ещё одна
    /// пара, `(owner_dest → credential владельца)`, заводится на вступлении из
    /// owner binding'а Welcome'а. Всё остальное — рядовые члены, которых мы не
    /// приглашали сами — в карту сегодня не попадает, и удалить их нельзя:
    /// `MemberCredentialUnknown`.
    ///
    /// Отказы здесь **типизированы, а не строковые**: они уходят наверх
    /// событием `GroupMemberRemoveFailed`, и различить их надо разбором
    /// варианта, а не текста.
    ///
    /// `GROUP-REMOVE-NO-LOCAL-AUTHZ`: своя роль проверяется здесь той же
    /// матрицей [`can`], которой получатели проверяют пришедший Commit. До
    /// этого локальная сторона не проверяла ничего, и неправомочное удаление
    /// проворачивало epoch у инициатора, отвергалось всеми остальными и
    /// оставляло его одного на новой epoch'е — молча.
    ///
    /// Гейт стоит **после** проверок цели (владелец / неизвестный credential):
    /// они называют причину точнее, а мутации до него всё равно нет ни одной.
    ///
    /// `epoch` инкрементируется (`remove_member_by_identity` merge'ит
    /// pending commit). `fanout_targets` = оставшиеся (после remove)
    /// members кроме self — caller fan-out'ит commit через path_table.
    pub fn remove_member(
        &mut self,
        me: &PrivateIdentity,
        group_id: &[u8],
        member_dest_hash: [u8; ADDRESS_LEN],
        store: &mut min_store::Store,
    ) -> Result<RemoveOutcome, GroupRegistryError> {
        let (my_dest, my_identity) = my_role_keys(me);
        let entry = self.groups.get_mut(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "remove_member: unknown group_id={}",
                hex::encode(group_id)
            ))
        })?;

        if entry.owner_dest_hash == Some(member_dest_hash) {
            return Err(GroupRegistryError::MemberIsOwner {
                group_id: hex::encode(group_id),
                member_dest_hash: hex::encode(member_dest_hash),
            });
        }

        let cred = entry
            .dest_hash_map
            .get(&member_dest_hash)
            .ok_or_else(|| GroupRegistryError::MemberCredentialUnknown {
                group_id: hex::encode(group_id),
                member_dest_hash: hex::encode(member_dest_hash),
            })?
            .clone();

        // Self-remove идёт через `LeaveGroup` (F8 S2), не через remove_member.
        if cred == entry.credential_pk {
            return Err(GroupRegistryError::Registry(
                "remove_member: cannot remove self — use LeaveGroup (F8 S2)".into(),
            ));
        }

        let actor_role = entry.effective_role(&my_dest, &my_identity);
        let target_role = entry.effective_role(&member_dest_hash, &member_dest_hash);
        if !can(actor_role, Action::Kick, Some(target_role), entry.ctx()) {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::Kick,
                actor_role,
                target_role: Some(target_role),
            });
        }

        let holders_pre = entry.role_holders();
        let commit_bytes = entry.session.remove_member_by_identity(&cred)?;
        let new_epoch = entry.session.current_epoch();
        let role_changes = role_diff(&holders_pre, &entry.role_holders());

        // fanout_targets snapshot ПОСЛЕ remove (other_members_credentials
        // исключает self; removed более не в session.members()).
        let fanout_targets = entry.session.other_members_credentials();

        // Map: удалить освободившийся dest_hash.
        entry.dest_hash_map.remove(&member_dest_hash);

        entry.save(group_id, store, new_epoch)?;

        Ok(RemoveOutcome {
            commit_bytes,
            fanout_targets,
            new_epoch,
            removed_credential: cred,
            removed_dest_hash: member_dest_hash,
            role_changes,
        })
    }

    /// Changes `target_dest`'s role as a GroupContextExtensions
    /// commit that installs the new role registry — the role is a function
    /// of the group state, so every member reads it off the same commit.
    /// `Ok(None)` when the target already holds `new_role`: nothing is sent.
    ///
    /// The local gate mirrors the matrix members apply: the actor may change
    /// a role [`can`] lets him touch, never to a role above his own, and only
    /// the binding owner grants or takes a co-owner seat. What the registry
    /// itself forbids (the co-owner ceiling, whose admin a co-owner may drop)
    /// is `V`'s, checked before the commit is merged and returned as
    /// [`RatchetError::RegistryDenied`] with the epoch unmoved.
    pub fn change_role(
        &mut self,
        group_id: &[u8],
        target_dest: [u8; ADDRESS_LEN],
        new_role: Role,
        store: &mut min_store::Store,
    ) -> Result<Option<RoleChangeOutcome>, GroupRegistryError> {
        let entry = self.known_group_mut(group_id)?;
        let actor_role = entry.own_invite_role();
        let target_role = entry.effective_role(&target_dest, &target_dest);
        let binding_owner = entry.is_binding_owner();
        let pinned = entry.owner_dest_hash == Some(target_dest);
        let my_key = SigningKey::try_from(entry.credential_pk.as_slice()).map_err(|_| {
            GroupRegistryError::Registry("change_role: our credential is not a signing key".into())
        })?;
        // R10: a holder may drop his own entry — `V` lets anyone resign —
        // though `can` never lets a role touch its own rank.
        let resigning = new_role == Role::Member
            && entry
                .session
                .role_registry()
                .and_then(|registry| registry.get(&my_key).copied())
                .is_some_and(|own| own.subject_dest == target_dest);
        let permitted = if binding_owner {
            !pinned
        } else {
            resigning
                || can(
                    actor_role,
                    Action::PromoteDemote,
                    Some(target_role),
                    entry.ctx(),
                ) && new_role.rank() <= actor_role.rank()
                    && new_role != Role::Owner
        };
        if !permitted {
            return Err(GroupRegistryError::NotAuthorized {
                group_id: hex::encode(group_id),
                action: Action::PromoteDemote,
                actor_role,
                target_role: Some(target_role),
            });
        }
        if new_role == target_role {
            return Ok(None);
        }
        let unknown = || GroupRegistryError::MemberCredentialUnknown {
            group_id: hex::encode(group_id),
            member_dest_hash: hex::encode(target_dest),
        };
        let target_key = if resigning {
            my_key
        } else {
            SigningKey::try_from(
                entry
                    .dest_hash_map
                    .get(&target_dest)
                    .ok_or_else(unknown)?
                    .as_slice(),
            )
            .map_err(|_| unknown())?
        };

        let current = entry.session.role_registry().unwrap_or_default();
        let held = current.get(&target_key).copied();
        if held.is_some_and(|held| held.role_kind() == Some(EntryRole::Heir)) {
            return Err(GroupRegistryError::Registry(format!(
                "change_role: {} holds the heir seat",
                hex::encode(target_dest)
            )));
        }
        let was_co_owner = held.is_some_and(|held| held.role_kind() == Some(EntryRole::Owner));
        let since = entry.session.current_epoch();
        let mut entries: Vec<Entry> = current
            .entries()
            .iter()
            .filter(|kept| kept.subject_key != target_key)
            // Dropping a co-owner takes the admins he issued with him.
            .filter(|kept| {
                !(was_co_owner
                    && kept.role_kind() == Some(EntryRole::Admin)
                    && kept.issuer_key == target_key)
            })
            .copied()
            .collect();
        match new_role {
            Role::Owner => entries.push(Entry::co_owner(target_key, target_dest, since, my_key)),
            Role::Admin => entries.push(Entry::admin(target_key, target_dest, since, my_key)),
            Role::Member => {}
        }
        let registry = Registry::new(entries)
            .map_err(|e| GroupRegistryError::Registry(format!("change_role: {}", e.0)))?;

        let holders_pre = entry.role_holders();
        let commit_bytes = entry.session.commit_role_registry(&registry)?;
        let new_epoch = entry.session.current_epoch();
        let role_changes = role_diff(&holders_pre, &entry.role_holders());
        persist_entry(entry, group_id, store)?;
        Ok(Some(RoleChangeOutcome {
            commit_bytes,
            fanout_targets: entry.session.other_members_credentials(),
            new_epoch,
            role_changes,
        }))
    }

    /// Роль `dest` в группе: owner-pin, иначе `F` над текущим состоянием,
    /// дефолт `Member`. Unknown group ⇒ `None`. Read-only — для UI
    /// affordances (S7) и assert'ов.
    pub fn role_of(&self, group_id: &[u8], dest: &[u8; ADDRESS_LEN]) -> Option<Role> {
        Some(self.groups.get(group_id)?.effective_role(dest, dest))
    }

    /// GROUP-ROLES S7: openness группы (`Open` ⇒ Member вправе инвайтить;
    /// `Closed` ⇒ только Owner/Admin). Read-only для UI affordances; unknown
    /// group ⇒ `None`. Источник — persisted blob V4+ (`entry.openness`).
    pub fn openness_of(&self, group_id: &[u8]) -> Option<Openness> {
        self.groups.get(group_id).map(|e| e.openness)
    }

    /// The role our own invite is authorized with right now: what `F` gives
    /// our leaf key (the binding's key outside an owned group). Unknown
    /// group ⇒ `None`. Read-only, for UI affordances.
    /// Whether only the inviter has confirmed the epoch we joined
    /// at. `false` for an unknown group.
    pub fn only_inviter_vouches(&self, group_id: &[u8]) -> bool {
        self.groups
            .get(group_id)
            .is_some_and(|entry| entry.sole_voucher.is_some())
    }

    /// An application message from `sender_cred` decrypted in
    /// `group_id`. A sender other than the inviter and us confirms the
    /// group; returns `true` when that happened just now.
    pub fn note_app_sender(
        &mut self,
        group_id: &[u8],
        sender_cred: &[u8],
        store: &mut min_store::Store,
    ) -> Result<bool, GroupRegistryError> {
        let Some(entry) = self.groups.get_mut(group_id) else {
            return Ok(false);
        };
        let Some(voucher) = entry.sole_voucher.as_deref() else {
            return Ok(false);
        };
        if sender_cred == voucher || sender_cred == entry.credential_pk.as_slice() {
            return Ok(false);
        }
        entry.sole_voucher = None;
        persist_entry(entry, group_id, store)?;
        Ok(true)
    }

    pub fn own_invite_role(&self, group_id: &[u8]) -> Option<Role> {
        Some(self.groups.get(group_id)?.own_invite_role())
    }

    fn known_group_mut(&mut self, group_id: &[u8]) -> Result<&mut GroupEntry, GroupRegistryError> {
        self.groups.get_mut(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!("unknown group_id={}", hex::encode(group_id)))
        })
    }

    /// ANNOUNCE-A5: credentials всех членов всех наших групп, кроме себя.
    ///
    /// Нужно затем, что после слима оппортунистическая отправка требует
    /// подтянутого PQ-бандла адресата (`min_crypto::pair_envelope::seal` солит ключ
    /// адресом), а члены группы — это ровно тот список, кому мы обязаны уметь
    /// написать: commit'ы, Welcome-relay, роли, блокировки. Иначе первый же
    /// fan-out упирался бы в непривязанного соседа и молча пропускался.
    pub fn all_other_member_credentials(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self
            .groups
            .values()
            .flat_map(|e| e.session.other_members_credentials())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Credentials (Ed25519 sign-pubkey) всех членов группы КРОМЕ self —
    /// fan-out targets. Unknown group ⇒ пустой вектор.
    pub fn other_members_credentials(&self, group_id: &[u8]) -> Vec<Vec<u8>> {
        self.groups
            .get(group_id)
            .map(|e| e.session.other_members_credentials())
            .unwrap_or_default()
    }

    /// MLS credential (sign-pubkey) of `dest` in `group_id`'s
    /// `dest_hash_map`. `None` for an unknown group or dest.
    pub fn credential_of(&self, group_id: &[u8], dest: [u8; ADDRESS_LEN]) -> Option<Vec<u8>> {
        self.groups.get(group_id)?.dest_hash_map.get(&dest).cloned()
    }

    /// TASK-245: `group_id`'s `dest_hash_map` turned round, credential to
    /// dest, so a fan-out finds each member's address in one lookup.
    pub fn dests_by_credential(&self, group_id: &[u8]) -> HashMap<Vec<u8>, [u8; ADDRESS_LEN]> {
        self.groups
            .get(group_id)
            .map(|e| {
                e.dest_hash_map
                    .iter()
                    .map(|(dest, cred)| (cred.clone(), *dest))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Author dest of a group message whose MLS sender is `sender_cred` and
    /// whose LXMF envelope came from `carrier` (TASK-208).
    ///
    /// The carrier is only who delivered the packet: any member can forward
    /// another member's ciphertext. The author is the dest that
    /// `dest_hash_map` binds to `sender_cred`; the carrier stands in only
    /// when that binding is unknown and nothing contradicts it. `None` when
    /// the map proves the carrier is someone else — the author is then
    /// unknown, and naming the carrier would attribute the message to it.
    pub fn author_of(
        &self,
        group_id: &[u8],
        sender_cred: &[u8],
        carrier: [u8; ADDRESS_LEN],
    ) -> Option<[u8; ADDRESS_LEN]> {
        let map = &self.groups.get(group_id)?.dest_hash_map;
        if let Some((dest, _)) = map.iter().find(|(_, c)| c.as_slice() == sender_cred) {
            return Some(*dest);
        }
        match map.get(&carrier) {
            Some(c) if c.as_slice() != sender_cred => None,
            _ => Some(carrier),
        }
    }

    /// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: записать пары
    /// `(dest_hash → credential)`, разрешённые вызывающим по
    /// **announce-проверенному** ключу подписи из `path_table`.
    ///
    /// Зачем это вообще: `GroupMemberAdded` эмитится ровно из одного места и
    /// только owner-side, поэтому у вступившего по Welcome'у состав группы
    /// навсегда оставался `{пригласивший}` — он не видел никого, кого не
    /// приглашал сам, и удалить их не мог по построению
    /// (`MemberCredentialUnknown`). MLS-дерево при этом содержит ВСЕХ, но
    /// хранит их Ed25519-ключами, а UI знает только LXMF-адреса.
    ///
    /// **Почему это безопасно, а дешёвый обход — нет.** Пара берётся из
    /// announce'а, подписанного тем самым ключом, то есть «этот ключ
    /// принадлежит этому адресу» доказано. Отвергнутая альтернатива — учить
    /// пару у отправителя пакета: тогда любой член, переславший нам чужой
    /// свежий commit раньше автора, привязал бы credential автора к своему
    /// адресу, и следующее удаление било бы не по тому.
    ///
    /// Пары, чьего credential'а нет в дереве, отбрасываются: карта обязана
    /// описывать группу, а не то, что вызывающий сумел найти.
    ///
    /// Возвращает dest'ы, которых в карте ЕЩЁ НЕ БЫЛО, — по ним caller и
    /// эмитит состав, не повторяя уже известное.
    pub fn learn_member_credentials(
        &mut self,
        group_id: &[u8],
        pairs: &[([u8; ADDRESS_LEN], Vec<u8>)],
        store: &mut min_store::Store,
    ) -> Result<Vec<[u8; ADDRESS_LEN]>, GroupRegistryError> {
        let Some(entry) = self.groups.get_mut(group_id) else {
            return Ok(Vec::new()); // не наша группа / stale
        };
        let in_tree = entry.session.other_members_credentials();
        let mut fresh = Vec::new();
        for (dest, cred) in pairs {
            if !in_tree.iter().any(|c| c == cred) {
                // GROUP-SESSION-CREDENTIAL-DROP-SILENT: единственный молчащий
                // отброс сессионного слоя (рука D, 2026-09-01: 93 кандидата →
                // 9 → 1). Причина названа в логе, чтобы «участник не
                // резолвится» отличался от «ничего не приходило».
                tracing::debug!(
                    group_id = %hex::encode(group_id),
                    dest = %hex::encode(dest),
                    cred_len = cred.len(),
                    "credential пира не найден в MLS-дереве группы — пара отброшена"
                );
                continue;
            }
            if entry.dest_hash_map.get(dest) == Some(cred) {
                continue; // уже знаем ровно эту пару
            }
            entry.dest_hash_map.insert(*dest, cred.clone());
            fresh.push(*dest);
        }
        if fresh.is_empty() {
            return Ok(fresh);
        }

        persist_entry(entry, group_id, store)?;
        Ok(fresh)
    }

    /// GROUP-FS F8 S2: добровольно покинуть группу.
    ///
    /// **Honest-boundary**: нативного SelfRemove мы не шлём. Блокер НЕ в
    /// openmls (`leave_group` и `leave_group_via_self_remove` там публичны с
    /// 0.8.1) — в `min-ratchet` нет обработки Proposal'ов вообще, см.
    /// задачу `GROUP-SELF-REMOVE-NO-PROPOSAL`. Поэтому здесь
    /// local-drop + best-effort UI hint. MLS-epoch остальных НЕ продвигается
    /// до явного `RemoveGroupMember` от owner'а — оставшиеся продолжают
    /// шифровать к нашему leaf'у, наша stale-копия session'а будет видеть их
    /// сообщения, forward secrecy не обеспечена. **UI об этом молчит**
    /// (`group_leave_body` обещает только удаление локальных сообщений) —
    /// задача `F8-leave-warn-ui`.
    ///
    /// Возвращает `fanout_targets` = credentials оставшихся (excluding
    /// self) на момент leave. Затем сохраняет tombstone-row
    /// (`blob=&[]`, `previous_membership=true`) и dropает in-memory entry.
    ///
    /// **F9 tombstone-семантика**: row сохраняется (НЕ удаляется), чтобы
    /// при повторном Welcome для того же `group_id` (rejoin) UI мог
    /// различить «вы снова в группе X» vs «вы вступили в новую группу X»
    /// (см. `mls_groups.previous_membership` doc).
    /// Blob zerorized'ится (`&[]`) — старый MLS-snapshot после leave
    /// бесполезен для дальнейших операций, а forward-secrecy для leaver'а
    /// не страдает (оставшиеся продвинут epoch без него).
    pub fn leave_group(
        &mut self,
        group_id: &[u8],
        store: &mut min_store::Store,
    ) -> Result<LeaveOutcome, GroupRegistryError> {
        let entry = self.groups.get(group_id).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "leave_group: unknown group_id={}",
                hex::encode(group_id)
            ))
        })?;
        let fanout_targets = entry.session.other_members_credentials();
        let credential_pk = entry.credential_pk.clone();
        let expected_version = entry.persisted_version;
        let leave_epoch = entry.session.current_epoch();

        // F9 tombstone: blob=&[] + previous_membership=true. CAS expected
        // = текущая версия (atomic; UPSERT даже на пустой blob сохраняет
        // флаг). Сохраняем credential_pk/epoch как были на момент leave
        // (для list_by_cred — этот identity всё ещё «был» в группе).
        store
            .mls_group_save_cas(
                group_id,
                &credential_pk,
                /* state_bytes = */ &[],
                leave_epoch,
                /* previous_membership = */ true,
                expected_version,
            )
            .map_err(|e| GroupRegistryError::Store(format!("mls_group_save_cas tombstone: {e}")))?;

        // Drop local state. Pending-invites / outstanding fan-outs / buffered
        // app-msg'и для этой группы больше не нужны (tick'и не должны
        // ничего пытаться делать после leave).
        if let Some(mut entry) = self.groups.remove(group_id) {
            entry.drop_journal_row(store);
        }
        self.pending_invites
            .retain(|(_, gid), _| gid.as_slice() != group_id);
        self.outstanding_fanouts.remove(group_id);
        self.buffered_app_msgs.remove(group_id);
        self.deferred_commits.remove(group_id);
        let held_catchups = self.catchup_hold.drop_group(group_id);

        Ok(LeaveOutcome {
            fanout_targets,
            held_catchups,
        })
    }

    /// GROUP-ROLES S6c: применить admin-block/unblock участника.
    /// Единое ядро для wire-receive (актор =
    /// `source_hash` входящего signed `min:member_block`) И local-команды
    /// (актор = self).
    ///
    /// `Ok(Some(blocked))` — состояние block изменилось+заперсищено (node.rs
    /// emit `GroupMemberBlocked`/`GroupMemberUnblocked`); `Ok(None)` — no-op
    /// (уже в этом состоянии / stale-ts / replay — не доминирует);
    /// `Err(MemberBlockReject)` — fail-closed drop (warn).
    ///
    /// **Авторизация:** block = moderation-действие ранга `Kick`. Поверх
    /// ролям `F` над текущим состоянием группы:
    /// 1. `actor_role`: owner-pin (`owner_dest_hash` против LXMF dest ИЛИ
    ///    identity_hash) ⇒ `Owner`; иначе `F` по адресу, дефолт
    ///    `Member` (least-privilege ⇒ форж «я admin» fail-closed).
    /// 2. `target_role`: owner-pin защищает owner от блокировки admin'ом;
    ///    иначе дефолт `Member` (блокируемый часто не-член).
    /// 3. `can(actor, Kick, Some(target))` — иерархия «target ≤ actor».
    ///
    /// **LWW/replay (S6c, как S6a):** `ts` = подписанный LXMF-timestamp
    /// действия (receive передаёт `lxmf.timestamp`, send — общий `now_f64`).
    /// Применяем ⇔ доминирует над хранимым `(blocked, last_ts)`: `ts >
    /// last_ts`, либо на равном `ts` — **block (true) перекрывает unblock**
    /// (fail-secure tiebreak ⇒ детерминированная конвергенция). Stale/replay
    /// ⇒ `Ok(None)`. Доминирующий-же-state-новее-ts → ts-bump persist (без
    /// event) — держит регистр на максимуме (порядок прихода не расходит узлы).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_member_block(
        &mut self,
        group_id: &[u8],
        actor_dest: &[u8; ADDRESS_LEN],
        actor_identity: &[u8; ADDRESS_LEN],
        target_dest: &[u8; ADDRESS_LEN],
        blocked: bool,
        ts: f64,
        store: &mut min_store::Store,
    ) -> Result<Option<bool>, MemberBlockReject> {
        let entry = self
            .groups
            .get_mut(group_id)
            .ok_or(MemberBlockReject::UnknownGroup)?;

        // Роли — из `F` над текущим состоянием группы; owner-pin защищает
        // владельца, неизвестный (форж «я admin») — Member, fail-closed.
        let actor_role = entry.effective_role(actor_dest, actor_identity);
        let target_role = entry.effective_role(target_dest, target_dest);

        let ctx = GroupCtx {
            openness: entry.openness,
            kind: GroupKind::Group,
        };
        if !can(actor_role, Action::Kick, Some(target_role), ctx) {
            return Err(MemberBlockReject::NotAuthorized);
        }

        // LWW/replay: применяем ⇔ доминирует над хранимым `(blocked, last_ts)`.
        // Дефолт отсутствующего = `(false, 0.0)` (не заблокирован, baseline).
        // Tiebreak на равном ts: block (true) перекрывает unblock (fail-secure)
        // ⇒ детерминизм без хранения актора.
        let (stored_blocked, stored_ts) = entry
            .blocked
            .get(target_dest)
            .copied()
            .unwrap_or((false, 0.0));
        let dominates = ts > stored_ts || (ts == stored_ts && blocked && !stored_blocked);
        if !dominates {
            return Ok(None);
        }
        let state_changed = blocked != stored_blocked;

        // `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: место освобождается
        // только под НОВЫЙ адрес — обновление уже известного размер таблицы
        // не меняет.
        if !entry.blocked.contains_key(target_dest) {
            evict_lww_over_cap(&mut entry.blocked, entry.owner_dest_hash);
        }
        entry.blocked.insert(*target_dest, (blocked, ts));
        persist_entry(entry, group_id, store)
            .map_err(|e| MemberBlockReject::Persist(e.to_string()))?;

        // Event только если состояние реально изменилось (ts-bump того же
        // state — тихий persist).
        Ok(if state_changed { Some(blocked) } else { None })
    }

    /// GROUP-FS F10 S2: query `dest_hash ∈ blocked` для группы. Возвращает
    /// `false` если группа неизвестна (silent — caller сам решит как
    /// обработать unknown_group). Используется в node.rs handler'ах для
    /// add_group_member reject.
    pub fn is_blocked(&self, group_id: &[u8], dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .get(group_id)
            .is_some_and(|e| e.blocked.get(dest_hash).is_some_and(|(b, _)| *b))
    }

    /// The LWW token for a block/unblock issued by this node at `now_secs`.
    ///
    /// `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: the clock ticks in milliseconds, and
    /// on an equal ts [`Self::apply_member_block`] keeps the block, so an
    /// unblock issued in the block's millisecond was a silent no-op. The same
    /// went for a stored ts ahead of our clock (a peer's, within the skew cap).
    /// The own action is the latest one by construction, so it is stamped one
    /// clock step past the stored ts.
    pub fn own_member_block_ts(
        &self,
        group_id: &[u8],
        target: &[u8; ADDRESS_LEN],
        now_secs: f64,
    ) -> f64 {
        let stored_ts = self
            .groups
            .get(group_id)
            .and_then(|e| e.blocked.get(target))
            .map_or(f64::NEG_INFINITY, |(_, ts)| *ts);
        now_secs.max(stored_ts + OWN_BLOCK_TS_STEP_SECS)
    }

    /// Whether `dest` is a known member of any group held here, by the rule
    /// of [`Self::known_member_dests`]: the `CoMember` trust of a pair
    /// sender (`plans/pq-pair-envelope.md` §6).
    pub fn shares_a_group_with(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .keys()
            .any(|group_id| self.known_member_dests(group_id).contains(dest))
    }

    /// Whether `a` and `b` are both known members of one group held here, by
    /// the rule of [`Self::known_member_dests`]: a phone hands a member's
    /// bundle only to a member of the same group (`plans/pq-pair-envelope.md`
    /// §3.0, "who is given a foreign bundle").
    pub fn share_a_group(&self, a: &[u8; ADDRESS_LEN], b: &[u8; ADDRESS_LEN]) -> bool {
        self.groups.keys().any(|group_id| {
            let members = self.known_member_dests(group_id);
            members.contains(a) && members.contains(b)
        })
    }

    /// The known members of every group held here that `peer` is a known
    /// member of, `peer` left out, sorted: whom to ask for `peer`'s bundle
    /// (`plans/pq-pair-envelope.md` §3.0, source order item 3). The owner of
    /// a group may be this node.
    pub fn co_members_of(&self, peer: &[u8; ADDRESS_LEN]) -> Vec<[u8; ADDRESS_LEN]> {
        let mut out: Vec<[u8; ADDRESS_LEN]> = self
            .groups
            .keys()
            .map(|group_id| self.known_member_dests(group_id))
            .filter(|members| members.contains(peer))
            .flatten()
            .filter(|member| member != peer)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// GROUP-FS F10 S2: query `dest_hash ∈ blocked` хотя бы в одной из
    /// активных групп. Используется в node.rs kp_req handler'е для
    /// silent-drop: если sender заблокирован где-то у нас — не отвечаем
    /// kp_resp (anti-spam, не даём атакеру наш KP даже косвенно).
    pub fn is_blocked_anywhere(&self, dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .values()
            .any(|e| e.blocked.get(dest_hash).is_some_and(|(b, _)| *b))
    }

    /// Tick prune expired pending-invites. Возвращает `[(source_hash,
    /// group_id), …]` для эмита `GroupMemberInviteFailed{reason="timeout"}`.
    /// Mirror handshake `gc_expired` pattern.
    /// ANNOUNCE-A5: приглашения, которым пора повторить `kp_req`.
    ///
    /// Возвращает `(peer_dest, group_id)` для каждого pending-invite, чей
    /// последний `kp_req` уходил не позже `interval_ms` назад, и сразу
    /// отмечает попытку — вызывающий обязан отправить. Повтор безвреден по
    /// конструкции: `kp_req` это запрос без состояния, а дубль ответа
    /// обслуживается как свежий (SIM-FIND-4).
    pub fn pending_invites_due(
        &mut self,
        now_ms: i64,
        interval_ms: i64,
    ) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
        let mut due = Vec::new();
        for ((peer, _), invite) in self.pending_invites.iter_mut() {
            if now_ms.saturating_sub(invite.last_kp_req_ms) >= interval_ms {
                invite.last_kp_req_ms = now_ms;
                due.push((*peer, invite.group_id.clone()));
            }
        }
        due
    }

    pub fn gc_expired_pending(&mut self, now_ms: i64) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
        let mut expired = Vec::new();
        self.pending_invites.retain(|(source, _), invite| {
            if now_ms >= invite.expires_at_ms {
                expired.push((*source, invite.group_id.clone()));
                false
            } else {
                true
            }
        });
        // GROUP-FS F10 S4: prune expired QR-tokens. Silent (никаких событий —
        // owner просто перегенерирует token, scanner получит "invalid token").
        self.pending_qr_tokens
            .retain(|_, qr| now_ms < qr.expires_at_ms);
        // GROUP-ROLES S6b: prune expired welcome-owner ожидания (mirror).
        self.expected_welcome_owners
            .retain(|_, pin| now_ms < pin.expires_at_ms);
        // `KP-REQ-NO-RATE-LIMIT`: выданные KeyPackage'и живут ровно окно
        // приглашения — дальше повтор честнее обслужить свежим.
        self.issued_keypackages
            .retain(|_, kp| now_ms.saturating_sub(kp.minted_at_ms) < PENDING_INVITE_TTL_MS);
        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: a question nobody answered
        // expires with the invitation it belongs to, and expiry releases the
        // KeyPackage exactly as a "no" does — otherwise the pool slot stays
        // taken by an invitation its sender has long given up on.
        let mut lapsed: Vec<Vec<u8>> = Vec::new();
        self.pending_invite_offers.retain(|_, offer| {
            if now_ms >= offer.expires_at_ms {
                lapsed.push(offer.welcome_bytes.clone());
                false
            } else {
                true
            }
        });
        for welcome_bytes in &lapsed {
            self.forget_offer_keypackages(welcome_bytes);
        }
        self.refused_invite_senders.retain(|_, refused_at_ms| {
            now_ms.saturating_sub(*refused_at_ms) < PENDING_INVITE_TTL_MS
        });
        expired
    }

    /// The Session of `group_id`, if this node holds the group.
    pub fn session(&self, group_id: &[u8]) -> Option<&Session> {
        self.groups.get(group_id).map(|e| &e.session)
    }

    /// Test/diagnostic: получить mutable Session для group_id (для encrypt/
    /// decrypt capability-check). Возвращает None если такой группы нет.
    pub fn session_mut(&mut self, group_id: &[u8]) -> Option<&mut Session> {
        self.groups.get_mut(group_id).map(|e| &mut e.session)
    }

    /// GROUP-FS F6 S3: записать pending Welcome/Commit fan-out для
    /// target_cred. Owner вызывает после successful `handle_kp_response`:
    /// 1× Welcome для нового члена + N× Commit для existing-членов.
    pub fn record_outstanding(
        &mut self,
        group_id: Vec<u8>,
        target_cred: Vec<u8>,
        kind: FanoutKind,
        target_epoch: u64,
        now_ms: i64,
    ) {
        let entry = OutstandingFanout {
            target_cred,
            kind,
            target_epoch,
            last_sent_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(OUTSTANDING_EXPIRE_MS),
        };
        self.outstanding_fanouts
            .entry(group_id)
            .or_default()
            .push(entry);
    }

    /// GROUP-FS F6 S3: ack сигнал от group по результатам успешного
    /// app-msg decrypt'а. Снимает **все** outstandings группы с
    /// `target_epoch <= observed_epoch` (semantics: «хоть один член
    /// дошёл до этого epoch'а» — значит наш fan-out этой epoch'и
    /// hit'нул хотя бы одного валидного receiver'а). Возвращает
    /// количество снятых entries.
    pub fn ack_outstanding_for_group(&mut self, group_id: &[u8], observed_epoch: u64) -> usize {
        let Some(queue) = self.outstanding_fanouts.get_mut(group_id) else {
            return 0;
        };
        let before = queue.len();
        queue.retain(|o| o.target_epoch > observed_epoch);
        let removed = before - queue.len();
        if queue.is_empty() {
            self.outstanding_fanouts.remove(group_id);
        }
        removed
    }

    /// `GROUP-CONTROL-NO-APPLY-ACK`: precise ack — clears only the
    /// outstanding entry whose `target_cred` matches AND `target_epoch <=
    /// observed_epoch`, instead of [`Self::ack_outstanding_for_group`]'s "any
    /// member reached this epoch" rule, which clears retries even for
    /// members who never received anything (maintainer diagnosis 2026-09-14: one
    /// member's app-msg was clearing the retry for members who never got
    /// the Commit). Two callers: the `min:group_ack` receive handler
    /// (decision 2026-09-14 — the primary signal, keyed by the acker's own
    /// credential via `credential_of`), and the app-msg decrypt path
    /// narrowed to the sender's credential from
    /// `Session::decrypt_with_sender` (same bug, second occurrence).
    /// Returns the number of entries removed (0 or 1 — `target_cred` is
    /// unique per `(group_id, kind)` by construction of `record_outstanding`).
    pub fn ack_outstanding_for_target(
        &mut self,
        group_id: &[u8],
        target_cred: &[u8],
        observed_epoch: u64,
    ) -> usize {
        let Some(queue) = self.outstanding_fanouts.get_mut(group_id) else {
            return 0;
        };
        let before = queue.len();
        queue.retain(|o| !(o.target_cred == target_cred && o.target_epoch <= observed_epoch));
        let removed = before - queue.len();
        if queue.is_empty() {
            self.outstanding_fanouts.remove(group_id);
        }
        removed
    }

    /// TASK-234: `target_cred` has not acked the Welcome that added it to
    /// `group_id` yet — queued, but maybe not joined, and so unable to
    /// forward a Welcome (arm (4b) forwards only for its own groups).
    pub fn awaits_welcome_ack(&self, group_id: &[u8], target_cred: &[u8]) -> bool {
        self.outstanding_fanouts.get(group_id).is_some_and(|queue| {
            queue
                .iter()
                .any(|o| o.target_cred == target_cred && matches!(o.kind, FanoutKind::Welcome(_)))
        })
    }

    /// GROUP-FS F6 S3: tick — вернуть `(retries, expired)`.
    /// • retries: outstandings, которые надо переслать прямо сейчас
    ///   (`last_sent_ms + RETRY_MIN <= now_ms`). На вызывающей стороне
    ///   `last_sent_ms` обновляется автоматически (вызов = факт повтора).
    /// • expired: outstandings, чьё TTL вышло (`expires_at_ms <= now_ms`);
    ///   снимаются из реестра, caller эмитит `GroupMemberInviteFailed`.
    pub fn tick_outstanding(
        &mut self,
        now_ms: i64,
    ) -> (Vec<OutstandingRetry>, Vec<OutstandingExpired>) {
        let mut retries = Vec::new();
        let mut expired = Vec::new();
        let mut empty_groups: Vec<Vec<u8>> = Vec::new();
        for (group_id, queue) in self.outstanding_fanouts.iter_mut() {
            queue.retain_mut(|o| {
                if now_ms >= o.expires_at_ms {
                    expired.push(OutstandingExpired {
                        group_id: group_id.clone(),
                        target_cred: o.target_cred.clone(),
                        kind: o.kind.clone(),
                    });
                    return false;
                }
                if now_ms.saturating_sub(o.last_sent_ms) >= OUTSTANDING_RETRY_MIN_MS {
                    retries.push(OutstandingRetry {
                        group_id: group_id.clone(),
                        target_cred: o.target_cred.clone(),
                        kind: o.kind.clone(),
                        target_epoch: o.target_epoch,
                    });
                    o.last_sent_ms = now_ms;
                }
                true
            });
            if queue.is_empty() {
                empty_groups.push(group_id.clone());
            }
        }
        for g in empty_groups {
            self.outstanding_fanouts.remove(&g);
        }
        (retries, expired)
    }

    /// GROUP-FS F6 S3: количество outstanding fan-out'ов (тесты+диагностика).
    pub fn outstanding_count(&self) -> usize {
        self.outstanding_fanouts.values().map(|v| v.len()).sum()
    }

    /// GROUP-FS F6 S3 (receiver-side): буферизовать ciphertext, который
    /// не расшифровался — возможно мы отстаём по epoch'у. После
    /// `apply_commit` `flush_buffered_for_group` повторно прогонит
    /// ct через decrypt. Кап `BUFFER_PER_GROUP_MAX` сбрасывает старейший
    /// (FIFO) — DoS-resistance.
    pub fn buffer_app_msg(
        &mut self,
        group_id: Vec<u8>,
        ciphertext: Vec<u8>,
        sender_hint: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) {
        let q = self.buffered_app_msgs.entry(group_id.clone()).or_default();
        if q.len() >= BUFFER_PER_GROUP_MAX {
            // TASK-220: the evicted message is lost; its carrier hears it.
            if let Some(evicted) = q.pop_front() {
                self.nack_queue.push(
                    evicted.sender_hint,
                    &group_id,
                    min_lxmf::group_msg_hash(&evicted.ciphertext),
                );
            }
        }
        q.push_back(BufferedAppMsg {
            ciphertext,
            sender_hint,
            buffered_at_ms: now_ms,
        });
    }

    /// GROUP-FS F6 S3 (receiver-side): сбросить буфер группы — вернуть
    /// все накопленные ct'ы и очистить очередь. Caller повторно прогоняет
    /// каждый через `session.decrypt`; success ⇒ emit `GroupMessageReceived`,
    /// failure ⇒ silent drop (либо garbage, либо ещё более старый epoch,
    /// либо forge).
    pub fn flush_buffered_for_group(&mut self, group_id: &[u8]) -> Vec<BufferedAppMsgOut> {
        let Some(q) = self.buffered_app_msgs.remove(group_id) else {
            return Vec::new();
        };
        q.into_iter()
            .map(|b| BufferedAppMsgOut {
                ciphertext: b.ciphertext,
                sender_hint: b.sender_hint,
            })
            .collect()
    }

    /// TASK-170 §5: hold a catch-up message until its sender becomes a leaf.
    pub(crate) fn hold_catchup(
        &mut self,
        entry: crate::catchup_hold::HeldCatchup,
        now_ms: i64,
    ) -> crate::catchup_hold::HoldEvictions {
        self.catchup_hold.hold(entry, now_ms)
    }

    /// TASK-170 §5: the held catch-ups of `group_id` whose sender is now a
    /// leaf whose signature key and credential are that key; the rest keep
    /// waiting. Nothing when the group is not held.
    pub(crate) fn release_held_catchups(
        &mut self,
        group_id: &[u8],
    ) -> Vec<crate::catchup_hold::HeldCatchup> {
        let Some(entry) = self.groups.get(group_id) else {
            return Vec::new();
        };
        let session = &entry.session;
        self.catchup_hold.release(group_id, |sender_key| {
            session.has_member_signature_key(sender_key, Some(sender_key))
        })
    }

    /// TASK-170 §5: drop the catch-ups held longer than
    /// [`crate::catchup_hold::GROUP_CATCHUP_HOLD_TTL_MS`]; returns how many.
    pub fn expire_held_catchups(&mut self, now_ms: i64) -> usize {
        self.catchup_hold.expire(now_ms)
    }

    /// Bytes of catch-ups held for `group_id`.
    pub fn held_catchup_bytes(&self, group_id: &[u8]) -> usize {
        self.catchup_hold.group_bytes(group_id)
    }

    /// GROUP-FS F6 S3 (receiver-side): дропнуть буферизованные app-msg'и
    /// старше `BUFFER_TTL_MS` (вызывается из tick — Commit мог быть
    /// потерян совсем, висеть в буфере вечно не должны). Возвращает
    /// количество дропнутых.
    pub fn gc_expired_buffered(&mut self, now_ms: i64) -> usize {
        let mut dropped = 0;
        let mut empty: Vec<Vec<u8>> = Vec::new();
        for (gid, q) in self.buffered_app_msgs.iter_mut() {
            let before = q.len();
            let nack_queue = &mut self.nack_queue;
            q.retain(|b| {
                let live = now_ms.saturating_sub(b.buffered_at_ms) < BUFFER_TTL_MS;
                if !live {
                    // TASK-220: no Commit came for it; its carrier hears it.
                    nack_queue.push(b.sender_hint, gid, min_lxmf::group_msg_hash(&b.ciphertext));
                }
                live
            });
            dropped += before - q.len();
            if q.is_empty() {
                empty.push(gid.clone());
            }
        }
        for g in empty {
            self.buffered_app_msgs.remove(&g);
        }
        dropped
    }

    /// TASK-220: keep a group message this node sent, named by the hash of
    /// its ciphertext, for a NACK from one of `recipients`.
    pub(crate) fn keep_sent(
        &mut self,
        group_id: std::sync::Arc<[u8]>,
        ciphertext: &[u8],
        msg_ts_ms: i64,
        body: std::sync::Arc<[u8]>,
        recipients: Vec<Vec<u8>>,
        now_ms: i64,
    ) {
        let hash = min_lxmf::group_msg_hash(ciphertext);
        self.sent_keep
            .keep(group_id, hash, msg_ts_ms, body, recipients, now_ms);
    }

    /// TASK-220: the kept message `hash` for the member `cred` that named it.
    pub(crate) fn take_kept(
        &mut self,
        group_id: &[u8],
        hash: &[u8; min_lxmf::GROUP_MSG_HASH_LEN],
        cred: &[u8],
        now_ms: i64,
    ) -> Result<crate::group_nack::Resend, crate::group_nack::NotResent> {
        self.sent_keep.take_for(group_id, hash, cred, now_ms)
    }

    /// TASK-220: name a message of `group_id` this node can never open to
    /// `carrier` — unless it is a copy of one opened lately, which is no
    /// loss. A full queue refuses it; [`Self::take_nacks`] counts that.
    pub(crate) fn queue_nack(
        &mut self,
        carrier: [u8; ADDRESS_LEN],
        group_id: &[u8],
        ciphertext: &[u8],
    ) {
        let hash = min_lxmf::group_msg_hash(ciphertext);
        if self.opened.contains(&hash) {
            return;
        }
        self.nack_queue.push(carrier, group_id, hash);
    }

    /// TASK-220: remember a ciphertext this node opened.
    pub(crate) fn note_opened(&mut self, ciphertext: &[u8]) {
        self.opened.note(min_lxmf::group_msg_hash(ciphertext));
    }

    /// TASK-220: the NACKs waiting, and the losses the queue refused.
    pub(crate) fn take_nacks(&mut self) -> (Vec<([u8; ADDRESS_LEN], min_lxmf::GroupNack)>, usize) {
        self.nack_queue.take()
    }

    /// TASK-220: messages waiting to be named in a NACK (tests).
    pub fn nacks_waiting(&self) -> usize {
        self.nack_queue.len()
    }

    /// GROUP-FS F6 S3: количество буферизованных app-msg'ей (тесты+диагностика).
    pub fn buffered_count(&self) -> usize {
        self.buffered_app_msgs.values().map(|q| q.len()).sum()
    }

    /// GROUP-FS F6 S4: проверить и пометить welcome_bytes как «видели».
    /// `true` ⇒ уже видели в окне `WELCOME_DEDUP_TTL_MS` (caller дропает).
    /// `false` ⇒ первый раз; вторая позиция выходит из этого окна позже.
    /// Хеш = SHA-256 от полных welcome_bytes (детерминистичен, MLS-payload
    /// уникален по joiner_secret).
    pub fn is_welcome_duplicate(&mut self, welcome_bytes: &[u8], now_ms: i64) -> bool {
        let mut h = Sha256::new();
        h.update(welcome_bytes);
        let key: [u8; 32] = h.finalize().into();
        match self.recent_welcomes.get(&key) {
            Some(&first_seen_ms) if now_ms.saturating_sub(first_seen_ms) < WELCOME_DEDUP_TTL_MS => {
                true
            }
            _ => {
                self.trim_welcome_dedup(now_ms);
                self.recent_welcomes.insert(key, now_ms);
                false
            }
        }
    }

    /// `WELCOME-DEDUP-GC-NEVER-CALLED`: держит дедуп-окно под
    /// [`MAX_WELCOME_DEDUP_ENTRIES`] перед вставкой новой записи.
    ///
    /// Сначала по сроку годности — это не меняет семантику окна вообще.
    /// Если и после этого потолок достигнут (окно забито СВЕЖИМИ записями,
    /// то есть идёт залп), отдаём более старую половину: дедуп — оптимизация
    /// против релей-копий, а не гейт вступления (за него отвечают owner
    /// binding и проверка подписанта), и потерянная запись стоит одного лишнего разбора Welcome'а.
    /// Половина, а не одна запись: обход O(n) тогда приходится на n/2 вставок.
    fn trim_welcome_dedup(&mut self, now_ms: i64) {
        if self.recent_welcomes.len() < MAX_WELCOME_DEDUP_ENTRIES {
            return;
        }
        self.gc_expired_welcome_dedup(now_ms);
        if self.recent_welcomes.len() < MAX_WELCOME_DEDUP_ENTRIES {
            return;
        }
        let mut stamps: Vec<i64> = self.recent_welcomes.values().copied().collect();
        let mid = stamps.len() / 2;
        let (_, &mut cutoff, _) = stamps.select_nth_unstable(mid);
        self.recent_welcomes.retain(|_, &mut t| t > cutoff);
    }

    /// GROUP-FS F6 S4: GC дедуп-окна — дропать записи старше TTL.
    /// Возвращает количество дропнутых.
    pub fn gc_expired_welcome_dedup(&mut self, now_ms: i64) -> usize {
        let before = self.recent_welcomes.len();
        self.recent_welcomes
            .retain(|_, &mut t| now_ms.saturating_sub(t) < WELCOME_DEDUP_TTL_MS);
        before - self.recent_welcomes.len()
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: дропнуть незавершённые нарезки
    /// старше [`FRAG_BUF_TTL_MS`] (mirror `gc_expired_buffered`/
    /// `gc_expired_welcome_dedup`). Возвращает количество дропнутых.
    pub fn gc_expired_frag_bufs(&mut self, now_ms: i64) -> usize {
        let before = self.frag_bufs.len();
        self.frag_bufs
            .retain(|_, buf| now_ms.saturating_sub(buf.first_seen_ms) < FRAG_BUF_TTL_MS);
        before - self.frag_bufs.len()
    }

    /// Хватает ли места под новую нарезку из `total` частей: и по числу
    /// буферов ([`MAX_FRAG_BUFS`]), и по сумме объявленных частей
    /// ([`MAX_FRAG_PARTS_DECLARED`]). `stranger = Some(source)` сверх того
    /// меряет долю незнакомцев и квоту этого отправителя
    /// (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`).
    fn frag_buf_has_room(&self, total: u16, stranger: Option<&[u8; ADDRESS_LEN]>) -> bool {
        let fits_pool = self.frag_pool_has_room(total);
        let Some(source) = stranger else {
            return fits_pool;
        };
        let strangers = || self.frag_bufs.values().filter(|b| b.stranger);
        let stranger_parts: usize = strangers().map(|b| usize::from(b.total)).sum();
        let from_source = self.frag_bufs.keys().filter(|(s, _)| s == source).count();
        fits_pool
            && strangers().count() < MAX_STRANGER_FRAG_BUFS
            && stranger_parts + usize::from(total) <= MAX_STRANGER_FRAG_PARTS
            && from_source < MAX_FRAG_BUFS_PER_STRANGER
    }

    /// [`Self::frag_buf_has_room`] for the whole pool, shares aside.
    fn frag_pool_has_room(&self, total: u16) -> bool {
        let declared: usize = self.frag_bufs.values().map(|b| usize::from(b.total)).sum();
        self.frag_bufs.len() < MAX_FRAG_BUFS
            && declared + usize::from(total) <= MAX_FRAG_PARTS_DECLARED
    }

    /// TASK-256: free a place for a new cut from `newcomer` in a full pool:
    /// the oldest unfinished cut of the sender holding the most goes. The
    /// newcomer's own oldest goes when it is that sender — its retries come
    /// under a new `blob_id`, so its old unfinished cut is orphaned anyway.
    /// Another sender gives one up only while it holds at least two more
    /// than the newcomer, so two senders never take turns evicting each
    /// other, and a sender holding few keeps its cuts. `strangers_only`
    /// counts and evicts only the strangers' cuts (TASK-258: the share they
    /// fill frees a place for a late stranger too). A tie with the newcomer
    /// takes the newcomer's own, so the outcome does not hang on the map's
    /// order. `false`: nothing to give up.
    fn evict_heaviest_frag_buf(
        &mut self,
        newcomer: &[u8; ADDRESS_LEN],
        strangers_only: bool,
    ) -> bool {
        let mut held: HashMap<[u8; ADDRESS_LEN], usize> = HashMap::new();
        for ((source, _), buf) in &self.frag_bufs {
            if buf.stranger || !strangers_only {
                *held.entry(*source).or_default() += 1;
            }
        }
        let own = held.get(newcomer).copied().unwrap_or(0);
        let Some((heaviest, count)) = held
            .into_iter()
            .max_by_key(|(source, n)| (*n, source == newcomer))
        else {
            return false;
        };
        if heaviest != *newcomer && count < own + 2 {
            return false;
        }
        let oldest = self
            .frag_bufs
            .iter()
            .filter(|((source, _), buf)| *source == heaviest && (buf.stranger || !strangers_only))
            .min_by_key(|(_, buf)| buf.first_seen_ms)
            .map(|(key, _)| *key);
        oldest.is_some_and(|key| self.frag_bufs.remove(&key).is_some())
    }

    /// `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: отправитель, от которого мы ждём
    /// групповую мету, — член одной из наших групп, приглашённый нами или
    /// владелец, чей QR мы отсканировали.
    fn frag_source_is_known(&self, source: &[u8; ADDRESS_LEN]) -> bool {
        self.groups
            .values()
            .any(|g| g.dest_hash_map.contains_key(source))
            || self.pending_invites.keys().any(|(peer, _)| peer == source)
            || self.expected_welcome_owners.contains_key(source)
    }

    /// TASK-256: how many new cuts [`Self::record_fragment`] refused for want
    /// of room, since this registry was made.
    pub fn frag_refused_full(&self) -> u64 {
        self.frag_refused_full
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: количество незавершённых
    /// нарезок (тесты+диагностика).
    pub fn frag_bufs_count(&self) -> usize {
        self.frag_bufs.len()
    }

    /// GROUP-FS F6 S4: forge-protection — relay'у разрешено форвардить
    /// Welcome ТОЛЬКО если мы current member той же группы. Caller
    /// (node.rs welcome_relay arm) делает peek_group_id из welcome_bytes
    /// и спрашивает этот helper. `true` ⇒ можно форвардить, `false` ⇒
    /// drop (стороннему атакеру нельзя превратить нас в relay-узел).
    pub fn am_member_of(&self, group_id: &[u8]) -> bool {
        self.groups.contains_key(group_id)
    }

    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: MLS-credential участника по его LXMF
    /// `dest_hash`, если мы его знаем.
    ///
    /// Это ровно тот вопрос, на который отвечает [`Self::remove_member`], и
    /// ровно та причина, по которой он отказывает: `None` ⇒ удалить участника
    /// нельзя, потому что MLS удаляет по credential'у, а не по адресу. Наружу
    /// это нужно, чтобы UI не показывал «удалить» там, где нажатие заведомо
    /// вернёт [`GroupRegistryError::MemberCredentialUnknown`].
    ///
    /// Знание накапливается тремя путями: [`Self::handle_kp_response`] (кого
    /// мы приглашали сами), вступление по owner binding'у Welcome'а (владелец) и
    /// [`Self::learn_member_credentials`] на join'е (состав дерева, сверенный
    /// с announce-проверенным `path_table`). Без привязки к адресу остаются
    /// только те, кто ещё ни разу не анонсировался.
    pub fn member_credential(
        &self,
        group_id: &[u8],
        dest_hash: &[u8; ADDRESS_LEN],
    ) -> Option<&[u8]> {
        self.groups
            .get(group_id)
            .and_then(|e| e.dest_hash_map.get(dest_hash))
            .map(Vec::as_slice)
    }

    /// SEC-1 F8 hardening: проверка, что отправитель (`dest_hash` LXMF
    /// delivery + `identity_hash` Ed25519/X25519 identity-hash) — known
    /// member группы `group_id` (owner ИЛИ запись в `dest_hash_map`).
    /// Используется в `mls_left`-handler'е для отбрасывания spoof'нутых
    /// hint'ов от узлов, которые не состоят в группе.
    ///
    /// Семантика roster knowledge:
    /// - **Owner-side**: `dest_hash_map` накапливает (sender_dest →
    ///   credential) при каждом `handle_kp_response` → owner знает всех
    ///   приглашённых по их LXMF dest_hash. `owner_dest_hash` для
    ///   owner'а покрывает self.
    /// - **Welcomed-member-side**: карта наполняется на join'е из дерева
    ///   через announce-проверенный `path_table`
    ///   ([`Self::learn_member_credentials`]), плюс `owner_dest_hash` из
    ///   owner binding'а Welcome'а. Не анонсировавшиеся члены остаются
    ///   нераспознанными — их `mls_left` дропается (false-negative).
    ///
    /// **Почему сверяем ДВА хеша.** Сегодня `owner_dest_hash` — LXMF
    /// delivery-dest на обеих сторонах: `my_lxmf_dest_hash_for_owner` в
    /// `create_group` и `binding.owner_dest` в `join_welcome`. Сверка против `identity_hash` — это
    /// хвост прежней смешанной семантики (когда welcome-сторона писала туда
    /// `lxmf.source_hash`); ветка сохранена как терпимость к старым записям.
    pub fn is_member(
        &self,
        group_id: &[u8],
        dest_hash: &[u8; ADDRESS_LEN],
        identity_hash: &[u8; ADDRESS_LEN],
    ) -> bool {
        self.groups.get(group_id).is_some_and(|e| {
            e.dest_hash_map.contains_key(dest_hash)
                || e.owner_dest_hash == Some(*dest_hash)
                || e.owner_dest_hash == Some(*identity_hash)
        })
    }

    /// SEC-1 P1: LXMF dest_hash owner'а группы для production-grade проверки
    /// `min:mls_kicked` («отправитель обязан быть owner'ом»).
    ///
    /// Возвращает:
    /// - `Some([u8; ADDRESS_LEN])` — для свежей entry (создана `create_group` или
    ///   `handle_welcome` после SEC-1 P1).
    /// - `None` — для legacy V1/V2-blob'ов (decoder положил owner=None) ИЛИ
    ///   для unknown group_id. Caller (mls_kicked-handler в node.rs) делает
    ///   fail-closed на `None`.
    pub fn group_owner_dest_hash(&self, group_id: &[u8]) -> Option<[u8; ADDRESS_LEN]> {
        self.groups.get(group_id).and_then(|e| e.owner_dest_hash)
    }

    /// GROUP-FS F6 S4: количество дедуп-записей (тесты + диагностика).
    pub fn welcome_dedup_count(&self) -> usize {
        self.recent_welcomes.len()
    }
}

/// GROUP-FS F6 S5: detrministic tiebreak helper для concurrent-invite
/// сценария.
///
/// **Контекст** (read-this-first): OpenMLS direct-commit (наш режим)
/// НЕ поддерживает propose/commit split. Если два admin'а делают
/// `add_member` параллельно (admin A добавляет X, admin B добавляет Y,
/// оба на epoch=N):
/// - A локально → epoch=N+1 (его), fans out Commit_A.
/// - B локально → epoch=N+1 (его), fans out Commit_B.
/// - Receiver применяет первый прибывший Commit; второй падает с
///   epoch-mismatch (`apply_commit_for_group` возвращает Err).
/// - **State diverges per-receiver**: некоторые члены на A'shой
///   epoch=N+1, некоторые на B'шой epoch=N+1 — они не могут
///   расшифровать друг друга.
///
/// **Текущая позиция (S5, advisor-санкц.)**: природная MLS divergence
/// принята как honest-boundary. **Реконсилирование** (loser admin
/// detects loss + rollback + re-issue Add на winner'овой epoch) =
/// многонедельная работа (OpenMLS не имеет epoch rollback API)
/// + требует F8+ UX-flow. **НЕ в scope F6.**
///
/// **Что эта функция даёт**: deterministic ordering на (sign_pub_A,
/// sign_pub_B). Future caller (UI/coordination layer) может использовать
/// это чтобы (a) выбрать winner один раз без race, (b) показать loser'у
/// UI «совпадение — ваш Add отменён, повторите» (вместо silent-divergence).
///
/// Lex-compare байтов sign_pub'ов: меньший выигрывает. Каноническая
/// разрешение коллизий (а-ля Bitcoin tiebreak): простое, не зависит от
/// время-стампов (которые манипулируемые), полностью локально-вычислимо.
pub fn sign_pub_tiebreak(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.cmp(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_group_persists_and_registers_pending_invites() {
        let me = PrivateIdentity::generate();
        let bob_dest = [1u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let group_id = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        assert_eq!(reg.group_count(), 1);
        assert_eq!(reg.pending_count(), 1);
        let loaded = store.mls_group_load(&group_id).expect("load");
        assert!(loaded.is_some(), "group persisted to mls_groups");
    }

    // ---- GROUP-ROLES accessors ----

    /// Setup: the owner creates a group; `member_dest` is a dest the group
    /// has never seen, so its role is the default.
    #[allow(clippy::type_complexity)]
    fn roles_setup() -> (
        PrivateIdentity,
        GroupRegistry,
        min_store::Store,
        Vec<u8>,
        [u8; ADDRESS_LEN],
        [u8; ADDRESS_LEN],
    ) {
        let owner = PrivateIdentity::generate();
        let member_dest = [0x11u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&owner, &[], &mut store, 1_000)
            .expect("create_group");
        let owner_dest = reg.group_owner_dest_hash(&gid).expect("owner pin");
        (owner, reg, store, gid, owner_dest, member_dest)
    }

    #[test]
    fn role_of_owner_member_unknown() {
        // S4 accessor: owner-pin → Owner; a dest with no registry entry →
        // the default Member; unknown group → None. Promotion is covered by
        // `change_role` in `tests/group_roles_are_state.rs`.
        let (_o, reg, _store, gid, owner_dest, member_dest) = roles_setup();
        assert_eq!(reg.role_of(&gid, &owner_dest), Some(Role::Owner));
        assert_eq!(reg.role_of(&gid, &member_dest), Some(Role::Member));
        assert_eq!(
            reg.role_of(&gid, &[0xEEu8; ADDRESS_LEN]),
            Some(Role::Member)
        );
        assert_eq!(reg.role_of(b"nope", &owner_dest), None);
    }

    #[test]
    fn openness_of_known_closed_unknown_none() {
        // S7 accessor: known группа → дефолтная openness (Closed при create);
        // unknown group → None. Сравнение через to_u8 (без зависимости от
        // derive PartialEq на Openness).
        let (_o, reg, _store, gid, _owner_dest, _member_dest) = roles_setup();
        assert_eq!(
            reg.openness_of(&gid).map(|o| o.to_u8()),
            Some(Openness::Closed.to_u8()),
            "known группа отдаёт свою openness",
        );
        assert_eq!(
            reg.openness_of(b"nope").map(|o| o.to_u8()),
            None,
            "unknown группа ⇒ None",
        );
    }

    #[test]
    fn other_members_credentials_unknown_group_empty() {
        // S4 fan-out accessor: unknown group ⇒ пустой вектор (caller no-op).
        let (_o, reg, _store, _gid, _owner_dest, _member_dest) = roles_setup();
        assert!(reg.other_members_credentials(b"nope").is_empty());
    }

    #[test]
    fn handle_kp_request_returns_keypackage() {
        let me = PrivateIdentity::generate();
        let mut reg = GroupRegistry::new();
        let kp = reg
            .handle_kp_request(&me, [0x1a; ADDRESS_LEN], 1_000)
            .expect("kp_req");
        assert!(!kp.is_empty(), "non-empty KP bytes");
    }

    #[test]
    fn kp_response_without_pending_returns_none() {
        // Forge-protection: атакер шлёт kp_resp без существующего
        // pending-invite — мы НЕ делаем add_member.
        let bob_dest = [2u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let out = reg
            .handle_kp_response(bob_dest, b"opaque-kp-bytes", &mut store)
            .expect("handle kp_resp");
        assert!(out.is_none(), "silent drop без pending");
    }

    #[test]
    fn full_2node_create_kp_welcome_flow() {
        // Alice создаёт группу с Bob как initial_member; обменивается
        // kp_req/kp_resp; Bob join_from_welcome; обе стороны имеют group
        // с одинаковым group_id и могут encrypt/decrypt application msg.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_source: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        // 1. Alice: create_group → group_id, pending-invite для bob.
        let gid = alice_reg
            .create_group(&alice, &[bob_source], &mut alice_store, 1_000)
            .expect("create_group");
        assert_eq!(alice_reg.pending_count(), 1);

        // 2. Bob: handle_kp_request → свежий KP.
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");

        // 3. Alice: handle_kp_response → add_member + save + Welcome.
        let out = alice_reg
            .handle_kp_response(bob_source, &bob_kp, &mut alice_store)
            .expect("kp_resp")
            .expect("Some(HandleKpRespOut)");
        assert_eq!(out.group_id, gid, "тот же group_id, что Alice создала");
        assert_eq!(alice_reg.pending_count(), 0, "pending consumed");
        assert!(!out.welcome_bytes.is_empty());

        // 4. Bob: handle_welcome → join + save → одинаковый group_id.
        let welc = bob_reg
            .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
            .expect("handle_welcome");
        assert_eq!(welc.group_id, gid, "byte-equal group_id");

        // 5. Capability proof: Alice.encrypt → Bob.decrypt (direct Session
        // API, без LXMF wire — это F5 scope).
        let alice_session = alice_reg.session_mut(&gid).expect("alice session");
        let ct = alice_session.encrypt(b"hello, bob").expect("encrypt");
        let bob_session = bob_reg.session_mut(&gid).expect("bob session");
        let pt = bob_session.decrypt(&ct).expect("decrypt");
        assert_eq!(pt, b"hello, bob");
    }

    // ===== GROUP-FS F6 S3 unit tests =====

    fn dummy_outstanding_kind() -> FanoutKind {
        FanoutKind::Welcome(b"opaque-welcome-bytes".as_slice().into())
    }

    #[test]
    fn record_outstanding_accumulates_per_group() {
        let mut reg = GroupRegistry::new();
        let g1 = vec![0xAA; 8];
        let g2 = vec![0xBB; 8];
        reg.record_outstanding(g1.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g1.clone(), vec![2; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g2.clone(), vec![3; 32], dummy_outstanding_kind(), 1, 1_000);
        assert_eq!(reg.outstanding_count(), 3);
    }

    #[test]
    fn tick_outstanding_returns_retries_after_60s() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        // До 60s — нет retry.
        let (retries, expired) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS - 1);
        assert!(retries.is_empty(), "до 60s не повторяем");
        assert!(expired.is_empty());
        // На 60s — retry.
        let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS);
        assert_eq!(retries.len(), 1, "ровно один retry");
        assert_eq!(retries[0].group_id, g);
        // last_sent_ms обновился ⇒ следующий retry только через 60s.
        let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS + 1);
        assert!(retries.is_empty(), "сразу следом не повторяем");
    }

    /// `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`: повтор несёт epoch своего
    /// приглашения — по нему `node_loop` собирает Welcome и Commit в один пакет.
    #[test]
    fn tick_outstanding_carries_each_entry_target_epoch() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g.clone(), vec![2; 32], dummy_outstanding_kind(), 2, 1_000);
        let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS);
        let mut epochs: Vec<(Vec<u8>, u64)> = retries
            .into_iter()
            .map(|r| (r.target_cred, r.target_epoch))
            .collect();
        epochs.sort();
        assert_eq!(epochs, vec![(vec![1; 32], 1), (vec![2; 32], 2)]);
    }

    #[test]
    fn tick_outstanding_expires_after_ttl() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        let (_, expired) = reg.tick_outstanding(1_000 + OUTSTANDING_EXPIRE_MS);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].group_id, g);
        assert_eq!(reg.outstanding_count(), 0, "expired снят из реестра");
    }

    /// `ROLE-CHANGE-FANOUT-NO-RESYNC`: единый add-пакет собирается по
    /// group_id, поэтому классификация обязана жить рядом с вариантом, а не в
    /// `node_loop`, где под рукой один только group_id.
    #[test]
    fn only_an_invitation_rides_the_add_burst() {
        assert!(FanoutKind::Welcome(vec![1].into()).rides_the_add_burst());
        assert!(FanoutKind::Commit(vec![2].into()).rides_the_add_burst());
    }

    #[test]
    fn ack_outstanding_for_group_removes_at_or_below_epoch() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        // 2 outstanding на epoch=1, 1 на epoch=2.
        reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g.clone(), vec![2; 32], dummy_outstanding_kind(), 1, 1_000);
        reg.record_outstanding(g.clone(), vec![3; 32], dummy_outstanding_kind(), 2, 1_000);
        let removed = reg.ack_outstanding_for_group(&g, 1);
        assert_eq!(removed, 2, "epoch=1 outstanding'и сняты");
        assert_eq!(reg.outstanding_count(), 1, "epoch=2 остался");
        let removed = reg.ack_outstanding_for_group(&g, 2);
        assert_eq!(removed, 1);
        assert_eq!(reg.outstanding_count(), 0);
    }

    #[test]
    fn ack_outstanding_for_unknown_group_returns_zero() {
        let mut reg = GroupRegistry::new();
        let removed = reg.ack_outstanding_for_group(b"unknown", 1);
        assert_eq!(removed, 0);
    }

    /// `GROUP-CONTROL-NO-APPLY-ACK`: the bug `ack_outstanding_for_group`
    /// has — a message from ANY member clears retries for EVERY member of
    /// the group, even one who never received their own Commit (maintainer
    /// diagnosis 2026-09-14). `ack_outstanding_for_target` is the fix:
    /// acking cred A at epoch=1 must leave cred B's still-outstanding
    /// epoch=1 entry alone.
    #[test]
    fn ack_outstanding_for_target_clears_only_matching_cred() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xAA; 8];
        let cred_a = vec![1u8; 32];
        let cred_b = vec![2u8; 32];
        reg.record_outstanding(
            g.clone(),
            cred_a.clone(),
            dummy_outstanding_kind(),
            1,
            1_000,
        );
        reg.record_outstanding(
            g.clone(),
            cred_b.clone(),
            dummy_outstanding_kind(),
            1,
            1_000,
        );
        let removed = reg.ack_outstanding_for_target(&g, &cred_a, 1);
        assert_eq!(removed, 1, "только cred_a снят");
        assert_eq!(reg.outstanding_count(), 1, "cred_b всё ещё в очереди");
        // cred_b's own ack clears the remaining entry.
        let removed = reg.ack_outstanding_for_target(&g, &cred_b, 1);
        assert_eq!(removed, 1);
        assert_eq!(reg.outstanding_count(), 0);
    }

    #[test]
    fn ack_outstanding_for_target_respects_epoch_and_unknown_group() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xBB; 8];
        let cred = vec![9u8; 32];
        reg.record_outstanding(g.clone(), cred.clone(), dummy_outstanding_kind(), 2, 1_000);
        // Observed epoch below target_epoch ⇒ not yet caught up, entry stays.
        assert_eq!(reg.ack_outstanding_for_target(&g, &cred, 1), 0);
        assert_eq!(reg.outstanding_count(), 1);
        // Unknown group ⇒ 0, mirror `ack_outstanding_for_unknown_group_returns_zero`.
        assert_eq!(reg.ack_outstanding_for_target(b"unknown", &cred, 5), 0);
        // Matching cred at/after target_epoch ⇒ cleared.
        assert_eq!(reg.ack_outstanding_for_target(&g, &cred, 2), 1);
        assert_eq!(reg.outstanding_count(), 0);
    }

    #[test]
    fn buffer_app_msg_caps_at_max() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xCC; 8];
        for i in 0..(BUFFER_PER_GROUP_MAX + 5) {
            reg.buffer_app_msg(
                g.clone(),
                vec![i as u8],
                [0u8; ADDRESS_LEN],
                1_000 + i as i64,
            );
        }
        assert_eq!(reg.buffered_count(), BUFFER_PER_GROUP_MAX, "кап держится");
        assert_eq!(
            reg.nacks_waiting(),
            5,
            "TASK-220: each evicted one is named"
        );
        let flushed = reg.flush_buffered_for_group(&g);
        assert_eq!(flushed.len(), BUFFER_PER_GROUP_MAX);
        // FIFO drop — первые 5 ct'ов выпали, остался хвост.
        assert_eq!(flushed.first().unwrap().ciphertext, vec![5u8]);
        assert_eq!(
            flushed.last().unwrap().ciphertext,
            vec![(BUFFER_PER_GROUP_MAX + 4) as u8]
        );
    }

    #[test]
    fn flush_buffered_for_unknown_group_returns_empty() {
        let mut reg = GroupRegistry::new();
        let flushed = reg.flush_buffered_for_group(b"unknown");
        assert!(flushed.is_empty());
    }

    #[test]
    fn flush_clears_queue() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xCC; 8];
        reg.buffer_app_msg(g.clone(), b"ct-1".to_vec(), [1u8; ADDRESS_LEN], 1_000);
        reg.buffer_app_msg(g.clone(), b"ct-2".to_vec(), [2u8; ADDRESS_LEN], 1_001);
        let flushed = reg.flush_buffered_for_group(&g);
        assert_eq!(flushed.len(), 2);
        assert_eq!(reg.buffered_count(), 0, "queue очищена после flush");
        // sender_hint сохранён для диагностики.
        assert_eq!(flushed[0].sender_hint, [1u8; ADDRESS_LEN]);
        assert_eq!(flushed[1].sender_hint, [2u8; ADDRESS_LEN]);
    }

    // ===== GROUP-FS F6 S4 unit tests =====

    #[test]
    fn welcome_dedup_first_hit_returns_false_second_returns_true() {
        let mut reg = GroupRegistry::new();
        let w = b"opaque-welcome-bytes-stub";
        assert!(!reg.is_welcome_duplicate(w, 1_000), "первый раз — не dup");
        assert!(reg.is_welcome_duplicate(w, 1_001), "второй раз — dup");
        assert_eq!(reg.welcome_dedup_count(), 1);
    }

    #[test]
    fn welcome_dedup_distinct_bytes_distinct_entries() {
        let mut reg = GroupRegistry::new();
        assert!(!reg.is_welcome_duplicate(b"welcome-A", 1_000));
        assert!(!reg.is_welcome_duplicate(b"welcome-B", 1_001));
        assert_eq!(reg.welcome_dedup_count(), 2);
        assert!(reg.is_welcome_duplicate(b"welcome-A", 1_002), "A → dup");
        assert!(reg.is_welcome_duplicate(b"welcome-B", 1_003), "B → dup");
    }

    #[test]
    fn welcome_dedup_expires_after_ttl() {
        let mut reg = GroupRegistry::new();
        assert!(!reg.is_welcome_duplicate(b"old", 1_000));
        assert!(reg.is_welcome_duplicate(b"old", 1_500), "пока в окне — dup");
        // На TTL+ — НЕ dup (запись не gc'нута, но проверка отработает).
        assert!(
            !reg.is_welcome_duplicate(b"old", 1_000 + WELCOME_DEDUP_TTL_MS),
            "после TTL — НЕ dup (запись обновляется на новый now_ms)"
        );
    }

    #[test]
    fn gc_expired_welcome_dedup_drops_stale() {
        let mut reg = GroupRegistry::new();
        reg.is_welcome_duplicate(b"old", 1_000);
        reg.is_welcome_duplicate(b"new", 1_000 + WELCOME_DEDUP_TTL_MS / 2);
        assert_eq!(reg.welcome_dedup_count(), 2);
        let dropped = reg.gc_expired_welcome_dedup(1_000 + WELCOME_DEDUP_TTL_MS);
        assert_eq!(dropped, 1, "old (TTL вышел) дропнут, new (в окне) остался");
        assert_eq!(reg.welcome_dedup_count(), 1);
    }

    #[test]
    fn sign_pub_tiebreak_lex_compare() {
        use std::cmp::Ordering;
        assert_eq!(sign_pub_tiebreak(&[1, 2, 3], &[1, 2, 4]), Ordering::Less);
        assert_eq!(sign_pub_tiebreak(&[1, 2, 4], &[1, 2, 3]), Ordering::Greater);
        assert_eq!(sign_pub_tiebreak(&[1, 2, 3], &[1, 2, 3]), Ordering::Equal);
        // Short vs long: short is Less when it's a prefix of long.
        assert_eq!(sign_pub_tiebreak(&[1, 2], &[1, 2, 3]), Ordering::Less);
    }

    #[test]
    fn am_member_of_true_only_for_known_group_id() {
        let me = PrivateIdentity::generate();
        let bob_dest = [4u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .unwrap();
        assert!(reg.am_member_of(&gid), "наша группа");
        assert!(!reg.am_member_of(b"unknown-group-id"), "чужая → false");
    }

    #[test]
    fn gc_expired_buffered_drops_stale() {
        let mut reg = GroupRegistry::new();
        let g = vec![0xCC; 8];
        reg.buffer_app_msg(g.clone(), b"old".to_vec(), [1u8; ADDRESS_LEN], 1_000);
        reg.buffer_app_msg(
            g.clone(),
            b"new".to_vec(),
            [2u8; ADDRESS_LEN],
            1_000 + BUFFER_TTL_MS,
        );
        let dropped = reg.gc_expired_buffered(1_000 + BUFFER_TTL_MS);
        assert_eq!(dropped, 1, "old дропнут (ровно TTL = expired)");
        assert_eq!(reg.buffered_count(), 1);
        let (nacks, refused) = reg.take_nacks();
        assert_eq!(refused, 0);
        let [(carrier, nack)] = &nacks[..] else {
            panic!("TASK-220: the expired one is named, {}", nacks.len())
        };
        assert_eq!(*carrier, [1u8; ADDRESS_LEN], "to its carrier");
        assert_eq!(nack.hashes, [min_lxmf::group_msg_hash(b"old")]);
        let flushed = reg.flush_buffered_for_group(&g);
        assert_eq!(flushed[0].ciphertext, b"new");
    }

    #[test]
    fn gc_expired_frag_bufs_drops_stale() {
        let mut reg = GroupRegistry::new();
        let source = [9u8; ADDRESS_LEN];
        let old_blob = [1u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        let new_blob = [2u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        reg.record_fragment(
            source,
            &min_lxmf::GroupMetaFragRef {
                blob_id: old_blob,
                index: 0,
                total: 2,
                chunk: vec![1],
            },
            1_000,
        );
        reg.record_fragment(
            source,
            &min_lxmf::GroupMetaFragRef {
                blob_id: new_blob,
                index: 0,
                total: 2,
                chunk: vec![2],
            },
            1_000 + FRAG_BUF_TTL_MS,
        );
        let dropped = reg.gc_expired_frag_bufs(1_000 + FRAG_BUF_TTL_MS);
        assert_eq!(dropped, 1, "old дропнут (ровно TTL = expired)");
        assert_eq!(reg.frag_bufs_count(), 1);
    }

    /// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: до фикса — 64/64 незавершённых
    /// нарезок отвергают ЛЮБУЮ новую пару `(source_hash, blob_id)`, включая
    /// честную одночастную, НАВСЕГДА (буфер освобождается только полной
    /// сборкой). Справка об исполнении: `record_fragment` для всех 64
    /// заполняющих вызовов реально вернул `None` (неполно, не отказ по
    /// иной причине) — проверено `assert!` в цикле, а не по факту
    /// заполнения счётчика.
    #[test]
    fn record_fragment_evicts_stale_bufs_on_overflow() {
        // `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: все отправители здесь
        // незнакомы, поэтому потолок сцены — их доля пула, по одному
        // буферу на отправителя.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        for i in 0..MAX_STRANGER_FRAG_BUFS {
            let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
            blob_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let frag = min_lxmf::GroupMetaFragRef {
                blob_id,
                index: 0,
                total: 2,
                chunk: vec![0xAA],
            };
            let mut filler = [0u8; ADDRESS_LEN];
            filler[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let out = reg.record_fragment(filler, &frag, 1_000);
            assert!(out.is_none(), "buf #{i} неполон — ждём второй чанк");
        }
        assert_eq!(reg.frag_bufs_count(), MAX_STRANGER_FRAG_BUFS);

        // Сверх потолка, до TTL — честная нарезка всё ещё отвергается
        // (старые буферы ещё живы).
        let mut too_soon_blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        too_soon_blob_id[0] = 0xEE;
        let too_soon = min_lxmf::GroupMetaFragRef {
            blob_id: too_soon_blob_id,
            index: 0,
            total: 1,
            chunk: b"too-soon".to_vec(),
        };
        assert_eq!(
            reg.record_fragment(source, &too_soon, 1_000 + FRAG_BUF_TTL_MS - 1),
            None,
            "буфер ещё полон, TTL не наступил",
        );
        assert_eq!(reg.frag_refused_full(), 1, "the refusal is counted");

        // После TTL: 64 стухших буфера освобождают место, честная
        // одночастная нарезка собирается сразу этим же вызовом.
        let mut honest_blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        honest_blob_id[0] = 0xFF;
        let honest = min_lxmf::GroupMetaFragRef {
            blob_id: honest_blob_id,
            index: 0,
            total: 1,
            chunk: b"honest-reassembly".to_vec(),
        };
        let out = reg.record_fragment(source, &honest, 1_000 + FRAG_BUF_TTL_MS);
        assert_eq!(
            out,
            Some(b"honest-reassembly".to_vec()),
            "GROUP-META-FRAG-BUFS-NEVER-EXPIRE: TTL освободил место",
        );
        // 64 протухших дропнуты gc'ом внутри record_fragment; новый буфер
        // собрался и тут же удалился (one-shot) — карта снова пуста.
        assert_eq!(reg.frag_bufs_count(), 0);
    }

    /// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: длинные нарезки упираются
    /// в сумму объявленных частей раньше, чем в число буферов, — память
    /// сборщика не выросла вместе с индексом.
    #[test]
    fn record_fragment_refuses_past_the_declared_parts_budget() {
        // All senders here are strangers, one cut each, so the budget in
        // play is the strangers' share (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`).
        let max_total = min_lxmf::MAX_GROUP_META_FRAG_PARTS;
        let fit = MAX_STRANGER_FRAG_PARTS / usize::from(max_total);
        assert!(
            fit < MAX_STRANGER_FRAG_BUFS,
            "the scene must hit parts, not buffers"
        );
        let mut reg = GroupRegistry::new();
        let source = |i: usize| {
            let mut source = [0u8; ADDRESS_LEN];
            source[..8].copy_from_slice(&(i as u64).to_be_bytes());
            source
        };
        let cut = |i: usize, total: u16| {
            let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
            blob_id.copy_from_slice(&(i as u64).to_be_bytes());
            min_lxmf::GroupMetaFragRef {
                blob_id,
                index: 0,
                total,
                chunk: vec![0xAA],
            }
        };
        for i in 0..fit {
            assert!(reg
                .record_fragment(source(i), &cut(i, max_total), 1_000)
                .is_none());
        }
        // Execution proof: every long cut above was admitted, not refused.
        assert_eq!(reg.frag_bufs_count(), fit);

        reg.record_fragment(source(fit), &cut(fit, max_total), 1_000);
        assert_eq!(reg.frag_bufs_count(), fit, "one more long cut is refused");

        // Control: the refusal is the parts budget, not the buffer count — a
        // short cut still fits in what is left.
        let left = MAX_STRANGER_FRAG_PARTS - fit * usize::from(max_total);
        assert!(left >= 2);
        reg.record_fragment(source(fit + 1), &cut(fit + 1, 2), 1_000);
        assert_eq!(reg.frag_bufs_count(), fit + 1);

        // After the TTL the stale cuts make room again.
        reg.record_fragment(
            source(fit + 2),
            &cut(fit + 2, max_total),
            1_000 + FRAG_BUF_TTL_MS,
        );
        assert_eq!(reg.frag_bufs_count(), 1);
    }

    /// A cut longer than 255 parts reassembles, and its parity still repairs
    /// one lost data part — the path the `u8` index made unreachable.
    #[test]
    fn a_cut_past_255_parts_reassembles_with_one_part_lost() {
        let n_data: u16 = 400;
        let total = n_data + 1;
        let chunks: Vec<Vec<u8>> = (0..n_data)
            .map(|i| vec![(i % 251) as u8, (i / 251) as u8, 0x5A])
            .collect();
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let parity = parity_of(&refs, 3);
        let mut reg = GroupRegistry::new();
        let source = [3u8; ADDRESS_LEN];
        let lost = 300u16;
        for i in (0..n_data).filter(|i| *i != lost) {
            let out = reg.record_fragment(source, &frag(i, total, &chunks[usize::from(i)]), 1_000);
            assert!(out.is_none(), "part {i} alone does not complete the cut");
        }
        let out = reg.record_fragment(source, &frag(n_data, total, &parity), 1_000);
        assert_eq!(out, Some(chunks.concat()), "parity repaired part {lost}");
    }

    /// Хелпер для тестов паритета: один фрагмент нарезки.
    fn frag(index: u16, total: u16, chunk: &[u8]) -> min_lxmf::GroupMetaFragRef {
        min_lxmf::GroupMetaFragRef {
            blob_id: [0x5Au8; min_lxmf::GROUP_META_FRAG_ID_LEN],
            index,
            total,
            chunk: chunk.to_vec(),
        }
    }

    /// XOR чанков, добитых нулями до `width` — то же, что считает отправитель.
    fn parity_of(chunks: &[&[u8]], width: usize) -> Vec<u8> {
        let mut out = vec![0u8; width];
        for c in chunks {
            for (o, b) in out.iter_mut().zip(c.iter()) {
                *o ^= *b;
            }
        }
        out
    }

    #[test]
    fn parity_recovers_a_lost_middle_chunk() {
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
        let par = parity_of(&[a, b, c], 4);
        // total = 3 данных + 1 паритет. Средний чанк в эфире потерян.
        assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
        assert_eq!(reg.record_fragment(source, &frag(2, 4, c), 1_000), None);
        let out = reg.record_fragment(source, &frag(3, 4, &par), 1_000);
        assert_eq!(
            out,
            Some(b"AAAABBBBCC".to_vec()),
            "паритет обязан восстановить одну стёртую часть",
        );
        assert_eq!(reg.frag_bufs_count(), 0, "буфер one-shot");
    }

    #[test]
    fn parity_recovers_a_lost_last_chunk_by_trimming_zero_padding() {
        // Последний чанк короче остальных, и его истинную длину приёмник
        // знает только по хвостовым нулям. Неверная догадка не портит
        // сообщение: собранную нарезку дальше проверяет подпись.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
        let par = parity_of(&[a, b, c], 4);
        assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
        assert_eq!(reg.record_fragment(source, &frag(1, 4, b), 1_000), None);
        let out = reg.record_fragment(source, &frag(3, 4, &par), 1_000);
        assert_eq!(out, Some(b"AAAABBBBCC".to_vec()));
    }

    #[test]
    fn parity_is_never_concatenated_into_the_output() {
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b) = (&b"AAAA"[..], &b"BB"[..]);
        // Обе части данных на месте — паритет не нужен и не ждётся: нарезка
        // из `total = 3` собирается ДВУМЯ фрагментами, а не тремя.
        assert_eq!(reg.record_fragment(source, &frag(0, 3, a), 1_000), None);
        let out = reg.record_fragment(source, &frag(1, 3, b), 1_000);
        assert_eq!(
            out,
            Some(b"AAAABB".to_vec()),
            "паритет — избыточность, а не данные; в выход он не попадает",
        );
        assert_eq!(reg.frag_bufs_count(), 0, "буфер закрыт без паритета");
    }

    #[test]
    fn parity_repairs_as_soon_as_it_can_not_only_at_the_end() {
        // Порядок прихода произволен: если стёртая часть одна, а паритет уже
        // пришёл, чинить надо немедленно — ждать «все total» нечего, эта
        // часть не придёт уже никогда.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b) = (&b"AAAA"[..], &b"BB"[..]);
        let par = parity_of(&[a, b], 4);
        assert_eq!(reg.record_fragment(source, &frag(0, 3, a), 1_000), None);
        let out = reg.record_fragment(source, &frag(2, 3, &par), 1_000);
        assert_eq!(out, Some(b"AAAABB".to_vec()));
    }

    #[test]
    fn two_lost_data_chunks_stay_unreassembled() {
        // Паритет чинит ровно одну стёртую часть. Две — это уже работа
        // запроса недостающих, и молча отдавать мусор здесь нельзя.
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
        let par = parity_of(&[a, b, c], 4);
        assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
        assert_eq!(
            reg.record_fragment(source, &frag(3, 4, &par), 1_000),
            None,
            "двух стёртых паритет не покрывает",
        );
        assert_eq!(reg.frag_bufs_count(), 1, "буфер жив, ждёт остальных");
    }

    #[test]
    fn a_total_of_two_is_read_as_two_data_chunks() {
        // Отправитель шлёт паритет только при двух и более частях, поэтому
        // `total == 2` он не производит НИКОГДА: одна часть даёт total = 1,
        // две дают total = 3. Значит total == 2 может прийти только от
        // отправителя без паритета, и читать его надо по-старому — иначе
        // половина чужого сообщения молча уехала бы в «избыточность».
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        assert_eq!(
            reg.record_fragment(source, &frag(0, 2, b"AAAA"), 1_000),
            None
        );
        let out = reg.record_fragment(source, &frag(1, 2, b"BB"), 1_000);
        assert_eq!(out, Some(b"AAAABB".to_vec()));
    }

    #[test]
    fn a_single_chunk_message_carries_no_parity() {
        let mut reg = GroupRegistry::new();
        let source = [7u8; ADDRESS_LEN];
        let out = reg.record_fragment(source, &frag(0, 1, b"whole"), 1_000);
        assert_eq!(out, Some(b"whole".to_vec()));
    }

    #[test]
    fn gc_expired_pending_returns_expired_entries() {
        let me = PrivateIdentity::generate();
        let bob_dest = [3u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        // До TTL expired — pending присутствует.
        let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS - 1);
        assert!(expired.is_empty());
        assert_eq!(reg.pending_count(), 1);
        // После TTL expired — pending удаляется + возвращается.
        let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, bob_dest);
        assert_eq!(expired[0].1, gid);
        assert_eq!(reg.pending_count(), 0);
    }

    // ===== GROUP-FS F8 S1 unit tests =====

    #[test]
    fn encode_decode_entry_blob_roundtrip_with_map() {
        let mut map = HashMap::new();
        map.insert([1u8; ADDRESS_LEN], vec![0xAA; 32]);
        map.insert([2u8; ADDRESS_LEN], vec![0xBB; 32]);
        let session_stub = b"opaque-session-snapshot-bytes";
        let blob = encode_entry_blob(
            session_stub,
            &map,
            &BlockTable::new(),
            None,
            Openness::Closed,
            None,
        );
        let (sb, m, b, o, _op, _) = decode_entry_blob(&blob).expect("decode");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(&[1u8; ADDRESS_LEN]), Some(&vec![0xAA; 32]));
        assert_eq!(m.get(&[2u8; ADDRESS_LEN]), Some(&vec![0xBB; 32]));
        assert!(b.is_empty(), "no F10 blocked entries");
        assert!(o.is_none(), "owner_dest_hash=None when not supplied");
    }

    #[test]
    fn encode_decode_entry_blob_roundtrip_empty_map() {
        let session_stub = b"empty-map-snapshot";
        let blob = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            None,
            Openness::Closed,
            None,
        );
        let (sb, m, b, o, _op, _) = decode_entry_blob(&blob).expect("decode");
        assert_eq!(sb, session_stub);
        assert!(m.is_empty());
        assert!(b.is_empty());
        assert!(o.is_none());
    }

    #[test]
    fn decode_entry_blob_falls_back_to_legacy_raw_snapshot() {
        // Legacy F4–F6 формат: raw bytes без шапки. decode'ер должен
        // вернуть raw как session_blob, map=empty (carry-friendly без
        // forced миграции дев-state'ов).
        let legacy = b"legacy-raw-session-without-magic";
        let (sb, m, b, o, _op, _) = decode_entry_blob(legacy).expect("legacy fallback");
        assert_eq!(sb, legacy);
        assert!(m.is_empty());
        assert!(b.is_empty());
        assert!(o.is_none(), "legacy raw blob ⇒ owner=None");
    }

    #[test]
    fn decode_entry_blob_rejects_truncated_v1() {
        // Magic присутствует, но payload обрезан → Err.
        let mut bad = ENTRY_BLOB_MAGIC_V1.to_vec();
        bad.extend_from_slice(&[0u8; 2]); // n: только 2 байта вместо 4
        let res = decode_entry_blob(&bad);
        assert!(res.is_err(), "truncated v1 → Err");
    }

    // ===== F10 S1 entry_blob v2 + block/unblock unit tests =====

    #[test]
    fn f10_encode_decode_entry_blob_v2_roundtrip_with_blocked() {
        let mut map = HashMap::new();
        map.insert([1u8; ADDRESS_LEN], vec![0xAA; 32]);
        // S6c: blocked = BlockTable (LWW); тут оба заблокированы с ts.
        let mut blocked = BlockTable::new();
        blocked.insert([9u8; ADDRESS_LEN], (true, 5.0));
        blocked.insert([3u8; ADDRESS_LEN], (true, 7.0));
        let session_stub = b"v4-snapshot";
        let blob = encode_entry_blob(session_stub, &map, &blocked, None, Openness::Closed, None);
        assert!(
            blob.starts_with(ENTRY_BLOB_MAGIC_V9),
            "encode writes the V9 magic (TASK-3)"
        );
        let (sb, m, b, _o, _op, _) = decode_entry_blob(&blob).expect("decode");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 1);
        assert_eq!(b.len(), 2);
        assert_eq!(
            b.get(&[3u8; ADDRESS_LEN]),
            Some(&(true, 7.0)),
            "blocked+ts round-trip"
        );
        assert_eq!(b.get(&[9u8; ADDRESS_LEN]), Some(&(true, 5.0)));
    }

    #[test]
    fn f10_decode_v1_blob_has_empty_blocked() {
        // Forward-compat: V1 blob без F10 секции читается как blocked=empty.
        let mut map = HashMap::new();
        map.insert([5u8; ADDRESS_LEN], vec![0xCC; 16]);
        // Собрать v1-blob руками (encode пишет V2, чтобы сэмулировать legacy).
        let mut v1 = ENTRY_BLOB_MAGIC_V1.to_vec();
        v1.extend_from_slice(&1u32.to_be_bytes()); // n_map=1
        v1.extend_from_slice(&[5u8; ADDRESS_LEN]);
        v1.extend_from_slice(&16u32.to_be_bytes());
        v1.extend_from_slice(&[0xCC; 16]);
        let session_stub = b"v1-snapshot-bytes";
        v1.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v1.extend_from_slice(session_stub);
        let (sb, m, b, o, _op, _) = decode_entry_blob(&v1).expect("decode v1");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 1);
        assert!(b.is_empty(), "v1 blocked = empty by definition");
        assert!(o.is_none(), "v1 ⇒ owner=None (legacy)");
        let _ = map;
    }

    // ===== SEC-1 P1 entry_blob V3 + owner_dest_hash unit tests =====

    #[test]
    fn sec1_encode_decode_entry_blob_v3_roundtrip_with_owner() {
        let session_stub = b"v4-with-owner";
        let owner = Some([0x7Fu8; ADDRESS_LEN]);
        let blob = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            owner,
            Openness::Closed,
            None,
        );
        assert!(blob.starts_with(ENTRY_BLOB_MAGIC_V9));
        let (sb, _m, _b, o, _op, _) = decode_entry_blob(&blob).expect("decode v9");
        assert_eq!(sb, session_stub);
        assert_eq!(o, owner, "owner_dest_hash round-trip");
    }

    #[test]
    fn sec1_decode_v2_blob_has_owner_none() {
        // V2 blob (pre-SEC-1) — decoder возвращает owner=None для fail-closed.
        let mut v2 = ENTRY_BLOB_MAGIC_V2.to_vec();
        v2.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
        v2.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        let session_stub = b"v2-snapshot";
        v2.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v2.extend_from_slice(session_stub);
        let (sb, _m, _b, o, _op, _) = decode_entry_blob(&v2).expect("decode v2");
        assert_eq!(sb, session_stub);
        assert!(o.is_none(), "V2 ⇒ owner=None (legacy fail-closed)");
    }

    // ===== GROUP-ROLES entry_blob: openness (V8) and legacy role sections =====

    #[test]
    fn entry_blob_v8_round_trips_owner_and_openness() {
        let mut map = HashMap::new();
        map.insert([0x20; ADDRESS_LEN], vec![0xAB; 8]);
        let session_stub = b"v8-snapshot";
        let blob = encode_entry_blob(
            session_stub,
            &map,
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Open,
            None,
        );
        assert!(blob.starts_with(ENTRY_BLOB_MAGIC_V9));
        let (sb, m, _b, o, op, _) = decode_entry_blob(&blob).expect("decode v9");
        assert_eq!(sb, session_stub);
        assert_eq!(m, map);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert_eq!(op, Openness::Open, "openness round-trip");
    }

    /// The sole voucher round-trips through V9, a V8 blob decodes
    /// without one, and no strict prefix of a V9 blob decodes.
    #[test]
    fn entry_blob_v9_carries_the_sole_voucher() {
        let session_stub = b"v9-snapshot";
        let voucher = [0x44u8; 32];
        let v9 = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Closed,
            Some(&voucher),
        );
        let (sb, _m, _b, o, _op, sole) = decode_entry_blob(&v9).expect("decode v9");
        assert_eq!(sb, session_stub);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert_eq!(
            sole.as_deref(),
            Some(voucher.as_slice()),
            "voucher round-trip"
        );

        let decoded_truncations: Vec<usize> = (ENTRY_BLOB_MAGIC_V9.len()..v9.len())
            .filter(|len| decode_entry_blob(&v9[..*len]).is_ok())
            .collect();
        assert!(
            decoded_truncations.is_empty(),
            "v9 blob prefixes of these lengths decoded: {decoded_truncations:?}",
        );

        // A V8 blob is the V9 layout with no voucher byte.
        let none = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Closed,
            None,
        );
        let tail = 4 + session_stub.len();
        let mut v8 = ENTRY_BLOB_MAGIC_V8.to_vec();
        v8.extend_from_slice(&none[ENTRY_BLOB_MAGIC_V9.len()..none.len() - tail - 1]);
        v8.extend_from_slice(&none[none.len() - tail..]);
        let (sb, _m, _b, o, _op, sole) = decode_entry_blob(&v8).expect("decode v8");
        assert_eq!(sb, session_stub);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert!(sole.is_none(), "V8 carries no voucher");
    }

    /// A V7 blob decodes with its role table and certificate state
    /// stepped over, and no strict prefix of it decodes.
    #[test]
    fn entry_blob_v7_decodes_past_the_role_and_certificate_state() {
        let session_stub = b"v7-certs-snapshot";
        let v8 = encode_entry_blob(
            session_stub,
            &HashMap::new(),
            &BlockTable::new(),
            Some([0x10; ADDRESS_LEN]),
            Openness::Open,
            None,
        );
        // The encoder writes V9: drop its empty voucher byte to get the V8
        // prefix V7 shares.
        let tail = 4 + session_stub.len();
        let mut v7 = ENTRY_BLOB_MAGIC_V7.to_vec();
        v7.extend_from_slice(&v8[ENTRY_BLOB_MAGIC_V9.len()..v8.len() - tail - 1]);
        v7.extend_from_slice(&1u32.to_be_bytes()); // n_roles=1
        v7.extend_from_slice(&[0x21; ADDRESS_LEN]);
        v7.push(Role::Admin.to_u8());
        v7.extend_from_slice(&1_700_000_000.5f64.to_bits().to_le_bytes());
        v7.push(1); // own certificate present
        v7.extend_from_slice(&[0x5A; V7_ROLE_CERT_LEN]);
        v7.extend_from_slice(&2u32.to_be_bytes()); // n_pending=2
        v7.extend_from_slice(&[0x31; ADDRESS_LEN]);
        v7.extend_from_slice(&[0x32; ADDRESS_LEN]);
        v7.extend_from_slice(&v8[v8.len() - tail..]);

        let (sb, _m, _b, o, op, _) = decode_entry_blob(&v7).expect("decode v7");
        assert_eq!(sb, session_stub);
        assert_eq!(o, Some([0x10; ADDRESS_LEN]));
        assert_eq!(op, Openness::Open);

        let decoded_truncations: Vec<usize> = (ENTRY_BLOB_MAGIC_V7.len()..v7.len())
            .filter(|len| decode_entry_blob(&v7[..*len]).is_ok())
            .collect();
        assert!(
            decoded_truncations.is_empty(),
            "v7 blob prefixes of these lengths decoded: {decoded_truncations:?}",
        );
    }

    #[test]
    fn roles_s1_v3_blob_decodes_as_closed() {
        // A hand-built V3 blob: owner=X, map={A,B}. It decodes with
        // openness=Closed; roles are no longer synthesized.
        let owner = [0x7A; ADDRESS_LEN];
        let a = [0x01; ADDRESS_LEN];
        let b = [0x02; ADDRESS_LEN];
        let mut v3 = ENTRY_BLOB_MAGIC_V3.to_vec();
        v3.extend_from_slice(&2u32.to_be_bytes()); // n_map=2
        for dh in [a, b] {
            v3.extend_from_slice(&dh);
            v3.extend_from_slice(&4u32.to_be_bytes());
            v3.extend_from_slice(&[0xCC; 4]);
        }
        v3.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        v3.push(1u8); // owner_present=1
        v3.extend_from_slice(&owner);
        let session_stub = b"v3-migrate-snapshot";
        v3.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v3.extend_from_slice(session_stub);

        let (sb, m, _b, o, op, _) = decode_entry_blob(&v3).expect("decode v3");
        assert_eq!(sb, session_stub);
        assert_eq!(m.len(), 2);
        assert_eq!(o, Some(owner));
        assert_eq!(op, Openness::Closed, "миграция ⇒ Closed по умолчанию");
    }

    #[test]
    fn roles_s1_v4_role_section_is_stepped_over() {
        // A V4 role section, reserved role byte included, is read past and
        // discarded: the blob still decodes to its session.
        let mut v4 = ENTRY_BLOB_MAGIC_V4.to_vec();
        v4.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
        v4.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        v4.push(0u8); // owner_present=0
        v4.push(Openness::Closed.to_u8()); // openness
        v4.extend_from_slice(&2u32.to_be_bytes()); // n_roles=2
        v4.extend_from_slice(&[0x55; ADDRESS_LEN]);
        v4.push(3u8); // reserved/unknown → skip
        v4.extend_from_slice(&[0x66; ADDRESS_LEN]);
        v4.push(Role::Admin.to_u8()); // known → kept
        let session_stub = b"fwd-compat";
        v4.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
        v4.extend_from_slice(session_stub);

        let (sb, _m, _b, _o, _op, _) = decode_entry_blob(&v4).expect("decode v4 fwd");
        assert_eq!(sb, session_stub);
    }

    #[test]
    fn roles_s1_v4_rejects_truncated_role_entry() {
        // n_roles=1, но запись обрезана (нет role-байта) → Err.
        let mut bad = ENTRY_BLOB_MAGIC_V4.to_vec();
        bad.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
        bad.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
        bad.push(0u8); // owner_present=0
        bad.push(0u8); // openness=Closed
        bad.extend_from_slice(&1u32.to_be_bytes()); // n_roles=1
        bad.extend_from_slice(&[0x55; 16]); // dest_hash, но role-байт отсутствует
        assert!(
            decode_entry_blob(&bad).is_err(),
            "truncated role entry → Err"
        );
    }

    #[test]
    fn f10_block_unblock_persists_through_save_cas() {
        // E2E (S6c): owner block(X) → reload row → blob V6 несёт (X→true).
        // unblock(X, ts>) → reload → (X→false) tombstone (НЕ empty). Через blob.
        let alice = PrivateIdentity::generate();
        let target = [42u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&alice, &[], &mut store, 1_000)
            .expect("create_group");
        let owner_dest = reg.group_owner_dest_hash(&gid).expect("owner pin");

        assert!(!reg.is_blocked(&gid, &target));
        let added = reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_000.0,
                &mut store,
            )
            .expect("block ok");
        assert_eq!(added, Some(true), "первая блокировка ⇒ Some(true)");
        assert!(reg.is_blocked(&gid, &target));

        // Idempotent повтор того же state на новее-ts ⇒ ts-bump без события (None).
        let added2 = reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_001.0,
                &mut store,
            )
            .expect("block ok 2");
        assert_eq!(
            added2, None,
            "повторный block (тот же state) ⇒ None (no event)"
        );
        assert!(reg.is_blocked(&gid, &target), "всё ещё заблокирован");

        // Reload через decode_entry_blob — проверяем persist (blob V6 byte-level).
        let row = store
            .mls_group_load(&gid)
            .expect("load")
            .expect("row exists");
        let (_, _, blocked, _, _, _) = decode_entry_blob(&row.blob).expect("decode row");
        assert_eq!(
            blocked.get(&target).map(|(b, _)| *b),
            Some(true),
            "blocked=true persisted в blob V6"
        );

        // Unblock (новее ts ⇒ доминирует).
        let removed = reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                false,
                2_000.0,
                &mut store,
            )
            .expect("unblock ok");
        assert_eq!(removed, Some(false), "unblock смена state ⇒ Some(false)");
        assert!(!reg.is_blocked(&gid, &target));

        let row2 = store.mls_group_load(&gid).unwrap().unwrap();
        let (_, _, blocked2, _, _, _) = decode_entry_blob(&row2.blob).expect("decode row2");
        assert_eq!(
            blocked2.get(&target).map(|(b, _)| *b),
            Some(false),
            "unblock = (false, ts) tombstone, НЕ удаление (нужно для LWW)"
        );
    }

    #[test]
    fn f10_block_unknown_group_errors() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let res = reg.apply_member_block(
            b"never-exists",
            &[0u8; ADDRESS_LEN],
            &[0u8; ADDRESS_LEN],
            &[1u8; ADDRESS_LEN],
            true,
            1.0,
            &mut store,
        );
        assert!(matches!(res, Err(MemberBlockReject::UnknownGroup)));
    }

    // ---- GROUP-ROLES S6c: apply_member_block authz + LWW convergence ----

    #[test]
    fn member_block_forge_by_member_fail_closed() {
        // Не-owner/не-admin (дефолт Member) НЕ вправе блокировать (can(Kick) false).
        let (_o, mut reg, mut store, gid, _owner_dest, _member_dest) = roles_setup();
        let forger = [0x99u8; ADDRESS_LEN]; // не в role_table ⇒ Member
        let victim = [0x55u8; ADDRESS_LEN];
        let res =
            reg.apply_member_block(&gid, &forger, &forger, &victim, true, 1_000.0, &mut store);
        assert!(matches!(res, Err(MemberBlockReject::NotAuthorized)));
        assert!(!reg.is_blocked(&gid, &victim), "форж не применён");
    }

    #[test]
    fn member_block_replay_and_stale_dropped() {
        // S6c LWW: block@1000 применяется; replay@1000 (≤ stored) → None без
        // изменения; unblock@999 (stale, < stored) → None, остаётся заблокирован.
        let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
        let target = [0x77u8; ADDRESS_LEN];
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_000.0,
                &mut store
            )
            .unwrap(),
            Some(true)
        );
        // Replay того же block@1000: равный ts, тот же state ⇒ не доминирует
        // (tiebreak требует block && !stored_blocked — здесь stored уже true).
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_000.0,
                &mut store
            )
            .unwrap(),
            None,
            "replay block@equal-ts ⇒ None"
        );
        // Stale unblock@999 (< stored 1000) ⇒ drop, остаётся blocked.
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                false,
                999.0,
                &mut store
            )
            .unwrap(),
            None,
            "stale unblock ⇒ None"
        );
        assert!(
            reg.is_blocked(&gid, &target),
            "stale unblock не разблокировал"
        );
    }

    #[test]
    fn own_unblock_in_the_same_millisecond_as_the_block_takes_effect() {
        // `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: the local admin blocks and then
        // unblocks within one clock millisecond. On an equal ts the tiebreak
        // keeps the block, so the unblock must be stamped past the stored ts.
        let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
        let target = [0x72u8; ADDRESS_LEN];
        let now = 1_000.0;
        let block_ts = reg.own_member_block_ts(&gid, &target, now);
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            true,
            block_ts,
            &mut store,
        )
        .unwrap();
        let unblock_ts = reg.own_member_block_ts(&gid, &target, now);
        assert!(unblock_ts > block_ts, "the next own action must dominate");
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                false,
                unblock_ts,
                &mut store
            )
            .unwrap(),
            Some(false),
            "the own unblock in the same millisecond must apply"
        );
        assert!(!reg.is_blocked(&gid, &target));
    }

    #[test]
    fn member_block_converges_regardless_of_arrival_order() {
        // Два узла применяют block@1000 и unblock@2000 в РАЗНОМ порядке —
        // финальное состояние идентично (LWW: unblock@2000 доминирует).
        let target = [0x33u8; ADDRESS_LEN];
        let mk = || {
            let (_o, reg, store, gid, owner_dest, _m) = roles_setup();
            (reg, store, gid, owner_dest)
        };
        // Узел A: block затем unblock.
        let (mut ra, mut sa, ga, oda) = mk();
        ra.apply_member_block(&ga, &oda, &oda, &target, true, 1_000.0, &mut sa)
            .unwrap();
        ra.apply_member_block(&ga, &oda, &oda, &target, false, 2_000.0, &mut sa)
            .unwrap();
        // Узел B: unblock затем block (обратный порядок прихода).
        let (mut rb, mut sb, gb, odb) = mk();
        rb.apply_member_block(&gb, &odb, &odb, &target, false, 2_000.0, &mut sb)
            .unwrap();
        rb.apply_member_block(&gb, &odb, &odb, &target, true, 1_000.0, &mut sb)
            .unwrap();
        // Конвергенция: оба разблокированы (unblock@2000 победил).
        assert!(!ra.is_blocked(&ga, &target));
        assert!(!rb.is_blocked(&gb, &target));
    }

    #[test]
    fn member_block_equal_ts_block_wins_tiebreak() {
        // Fail-secure tiebreak: при равном ts block (true) перекрывает unblock.
        let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
        let target = [0x44u8; ADDRESS_LEN];
        // Сначала unblock@1500 (доминирует над baseline 0.0 ⇒ tombstone false).
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            false,
            1_500.0,
            &mut store,
        )
        .unwrap();
        assert!(!reg.is_blocked(&gid, &target));
        // block@1500 (равный ts) ⇒ block перекрывает (true && !stored_false).
        assert_eq!(
            reg.apply_member_block(
                &gid,
                &owner_dest,
                &owner_dest,
                &target,
                true,
                1_500.0,
                &mut store
            )
            .unwrap(),
            Some(true),
            "equal-ts block wins"
        );
        assert!(reg.is_blocked(&gid, &target));
    }

    #[test]
    fn f10_is_blocked_unknown_group_false() {
        let reg = GroupRegistry::new();
        assert!(!reg.is_blocked(b"missing", &[0u8; ADDRESS_LEN]));
    }

    #[test]
    fn remove_member_unknown_dest_hash_errors() {
        // Owner создаёт группу с pending'ом для bob, но handle_kp_response
        // ещё не был вызван ⇒ dest_hash_map пуст ⇒ remove_member(bob) =
        // Err(NotInMap). Это и есть owner-only ограничение: map наполняется
        // только когда KP-обмен реально произошёл.
        let me = PrivateIdentity::generate();
        let bob_dest = [7u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let gid = reg
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create_group");
        let res = reg.remove_member(&me, &gid, bob_dest, &mut store);
        assert!(res.is_err(), "ещё не added member (only pending) → Err");
    }

    #[test]
    fn remove_member_unknown_group_errors() {
        let me = PrivateIdentity::generate();
        let mut store = min_store::Store::open_in_memory().expect("open store");
        let mut reg = GroupRegistry::new();
        let res = reg.remove_member(&me, b"never-exists", [0u8; ADDRESS_LEN], &mut store);
        assert!(res.is_err(), "unknown group_id → Err");
    }

    #[test]
    fn remove_member_after_add_succeeds_and_advances_epoch() {
        // Alice создаёт + add(Bob) через kp-exchange → map[bob_dest] = cred.
        // remove_member(bob_dest) → Ok, epoch продвигается, fanout_targets
        // больше не содержит Bob'а (1:1 → пустой после remove).
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");

        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("kp_resp ok")
            .expect("some out");
        let epoch_after_add = kp_out.new_epoch;
        assert_eq!(epoch_after_add, 1, "F4 initial join → epoch 1");

        // Alice has Bob in map.
        let out = alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .expect("remove ok");
        assert_eq!(out.new_epoch, 2, "epoch продвинулся (Remove merge'ит)");
        assert!(
            out.fanout_targets.is_empty(),
            "1:1 после remove → 0 fanout-targets"
        );
        assert_eq!(out.removed_dest_hash, bob_dest);

        // Повторный remove → Err (map уже не содержит bob_dest).
        let again = alice_reg.remove_member(&alice, &gid, bob_dest, &mut alice_store);
        assert!(again.is_err(), "повторный remove идемпотентно Err");
    }

    #[test]
    fn remove_member_forward_secrecy_old_session_cannot_decrypt_new() {
        // Alice creates + add(Bob) → epoch 1. Alice removes Bob → Alice
        // epoch 2; Bob's session **остаётся на epoch 1** (он не получил
        // commit в этом юнит-тесте — wire-stub'а нет). Alice encrypt новое
        // сообщение на epoch 2 → Bob.decrypt должен FAIL. Это форвард-
        // секретность: член, удалённый из группы, не расшифровывает
        // последующий трафик.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        let _ = bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        // Alice removes Bob.
        let _ = alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .expect("remove ok");

        // Alice encrypt новое сообщение на epoch=2.
        let ct = alice_reg
            .session_mut(&gid)
            .unwrap()
            .encrypt(b"post-remove-secret")
            .expect("alice encrypt epoch 2");

        // Bob (всё ещё на epoch=1) decrypt FAIL.
        let res = bob_reg.session_mut(&gid).unwrap().decrypt(&ct);
        assert!(
            res.is_err(),
            "forward-secrecy: Bob (старая epoch) НЕ decrypt сообщение Alice (новая epoch)"
        );
    }

    #[test]
    fn remove_member_backward_remaining_rejects_old_epoch_from_removed() {
        // Та же постановка. Bob (на epoch=1) шлёт application-msg → Alice
        // (на epoch=2) reject. Это backward: даже если у атакера осталась
        // старая сессия, его попытки писать в группу после remove'а
        // отбрасываются current-epoch членом.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        let _ = bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        let _ = alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .expect("remove ok");

        // Bob (stale epoch=1) encrypt.
        let ct_stale = bob_reg
            .session_mut(&gid)
            .unwrap()
            .encrypt(b"stale-epoch-attack")
            .expect("bob encrypt on stale epoch");

        // Alice reject (epoch mismatch + removed leaf).
        let res = alice_reg.session_mut(&gid).unwrap().decrypt(&ct_stale);
        assert!(
            res.is_err(),
            "backward: Alice reject app-msg от удалённого Bob'а на старой epoch"
        );
    }

    #[test]
    fn leave_group_drops_state_and_returns_targets() {
        // Alice creates+add(Bob) → epoch 1. Alice leave_group → возвращает
        // fanout_targets с Bob credential; local state дропнут; row удалён.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let _ = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();

        // Сохраним credential Bob'а для сравнения.
        let bob_cred = alice_reg
            .session_mut(&gid)
            .unwrap()
            .other_members_credentials()
            .first()
            .cloned()
            .expect("bob in group");

        // Leave.
        let out = alice_reg
            .leave_group(&gid, &mut alice_store)
            .expect("leave ok");
        assert_eq!(out.fanout_targets.len(), 1);
        assert_eq!(out.fanout_targets[0], bob_cred);

        // Local state ушёл.
        assert!(!alice_reg.am_member_of(&gid), "локальный entry дропнут");
        assert!(alice_reg.session_mut(&gid).is_none());

        // F9 tombstone: row сохранён, blob пуст, previous_membership=true.
        let row = alice_store
            .mls_group_load(&gid)
            .expect("load")
            .expect("row остался tombstone'ом");
        assert!(row.blob.is_empty(), "blob zerorized после leave");
        assert!(row.previous_membership, "previous_membership=true sticky");

        // Повторный leave → Err (in-memory entry уже дропнут).
        let again = alice_reg.leave_group(&gid, &mut alice_store);
        assert!(again.is_err(), "повторный leave Err (entry уже dropped)");
    }

    #[test]
    fn leave_group_unknown_returns_err() {
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::new();
        let res = reg.leave_group(b"never-exists", &mut store);
        assert!(res.is_err());
    }

    #[test]
    fn entry_blob_persists_dest_hash_map_in_store() {
        // Доказательство, что F8 persist живёт: после handle_kp_response
        // map обновлена; raw blob в mls_groups содержит ENTRY_MAGIC_V1
        // + dest_hash → cred, который decode возвращает корректно.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
        let mut bob_reg = GroupRegistry::new();
        let mut alice_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .expect("create_group");
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .expect("kp_req");
        let _ = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .expect("kp_resp")
            .expect("some");

        let row = alice_store
            .mls_group_load(&gid)
            .expect("load")
            .expect("row exists");
        // Encode writes the V9 magic (V8 plus the sole voucher).
        assert!(
            row.blob.starts_with(ENTRY_BLOB_MAGIC_V9),
            "the blob starts with ENTRY_BLOB_MAGIC_V9"
        );
        let (_, map, _, _, _, _) = decode_entry_blob(&row.blob).expect("decode");
        assert_eq!(map.len(), 1, "alice persist'нула ровно 1 entry (bob)");
        assert!(map.contains_key(&bob_dest), "bob_dest → credential");
        // Roles come from the group state: bob is a Member, alice the Owner.
        let alice_dest = my_lxmf_dest_hash_for_owner(&alice);
        assert_eq!(alice_reg.role_of(&gid, &bob_dest), Some(Role::Member));
        assert_eq!(alice_reg.role_of(&gid, &alice_dest), Some(Role::Owner));
    }

    // ===== F9 S1 unit tests =====

    #[test]
    fn f9_leave_creates_tombstone_blob_empty_prev_true() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let _ = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();

        let row_before = alice_store
            .mls_group_load(&gid)
            .unwrap()
            .expect("row exists pre-leave");
        assert!(!row_before.blob.is_empty(), "blob непустой пока в группе");
        assert!(!row_before.previous_membership, "prev=false до leave");

        alice_reg.leave_group(&gid, &mut alice_store).unwrap();

        let row_after = alice_store
            .mls_group_load(&gid)
            .unwrap()
            .expect("tombstone остался");
        assert!(row_after.blob.is_empty(), "blob=&[] tombstone");
        assert!(row_after.previous_membership, "prev=true sticky");
        assert!(
            row_after.version > row_before.version,
            "version инкрементирован атомарно через save_cas"
        );
    }

    #[test]
    fn f9_welcome_fresh_join_sets_prev_false() {
        // Control: первый Welcome (нет prior row) → prev=false, expected=0.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        let bob_row = bob_store
            .mls_group_load(&gid)
            .unwrap()
            .expect("bob row exists");
        assert!(
            !bob_row.previous_membership,
            "fresh-join: prev=false (никогда не был в группе)"
        );
    }

    #[test]
    fn f9_welcome_after_leave_preserves_prev_true() {
        // Sticky-семантика: Bob join → leave (tombstone prev=true).
        // Alice (по плану F9 — реагирует на min:mls_left через node_loop
        // вызовом remove_member; здесь имитируем это прямым remove_member,
        // т.к. это unit-тест GroupRegistry, не node_loop) → re-invite Bob
        // (новый KP) → Bob handle_welcome → row.prev остаётся true.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        // Round 1: create + invite + welcome.
        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        // Bob leaves → tombstone prev=true.
        bob_reg.leave_group(&gid, &mut bob_store).unwrap();
        let row_post_leave = bob_store.mls_group_load(&gid).unwrap().expect("tombstone");
        assert!(row_post_leave.previous_membership);
        let leave_version = row_post_leave.version;

        // Alice реагирует на min:mls_left = remove Bob со своей стороны
        // (освобождает leaf-slot Bob'а; openmls отвергнет duplicate
        // signature-key иначе на повторном add_member).
        alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .unwrap();

        // Round 2: Alice re-invites Bob.
        alice_reg
            .register_pending_invite(&alice, &gid, bob_dest, 2_000)
            .unwrap();
        let bob_kp2 = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out2 = alice_reg
            .handle_kp_response(bob_dest, &bob_kp2, &mut alice_store)
            .unwrap()
            .unwrap();
        bob_reg
            .handle_welcome(&bob, &kp_out2.welcome_bytes, None, &mut bob_store)
            .unwrap();

        let row_post_rejoin = bob_store.mls_group_load(&gid).unwrap().expect("rejoin row");
        assert!(
            row_post_rejoin.previous_membership,
            "rejoin sticky: prev=true PRESERVED"
        );
        assert!(
            !row_post_rejoin.blob.is_empty(),
            "blob непустой после rejoin"
        );
        assert!(
            row_post_rejoin.version > leave_version,
            "version продвинут после rejoin (CAS expected=leave_version)"
        );
    }

    #[test]
    fn f9_welcome_after_leave_group_id_preserved() {
        // F9 group_id-preservation: rejoin использует тот же group_id, что
        // и первый join — старая локальная история (другой механизм) будет
        // линковаться. Здесь — точечный assert byte-equal gid pre/post.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let mut bob_reg = GroupRegistry::new();

        let gid = alice_reg
            .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
            .unwrap();
        let bob_kp = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out = alice_reg
            .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
            .unwrap()
            .unwrap();
        let out1 = bob_reg
            .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
            .unwrap();

        bob_reg.leave_group(&gid, &mut bob_store).unwrap();
        alice_reg
            .remove_member(&alice, &gid, bob_dest, &mut alice_store)
            .unwrap();

        alice_reg
            .register_pending_invite(&alice, &gid, bob_dest, 2_000)
            .unwrap();
        let bob_kp2 = bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap();
        let kp_out2 = alice_reg
            .handle_kp_response(bob_dest, &bob_kp2, &mut alice_store)
            .unwrap()
            .unwrap();
        let out2 = bob_reg
            .handle_welcome(&bob, &kp_out2.welcome_bytes, None, &mut bob_store)
            .unwrap();

        assert_eq!(out1.group_id, gid, "первый join group_id == создаваемому");
        assert_eq!(out2.group_id, gid, "rejoin group_id == первоначальному");
    }

    // ===== GROUP-FS F10 S4: QR-invite token =====

    #[test]
    fn f10_generate_invite_token_then_consume_returns_gid() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let token = alice_reg.generate_invite_token(&gid, 1_000).expect("token");
        assert_eq!(alice_reg.pending_qr_token_count(), 1);
        // Один-shot consume → возвращает group_id.
        let got = alice_reg
            .consume_invite_token(&token, 2_000)
            .expect("consume");
        assert_eq!(got, gid);
        // Second consume того же token → None (consumed).
        assert!(alice_reg.consume_invite_token(&token, 2_000).is_none());
        assert_eq!(alice_reg.pending_qr_token_count(), 0);
    }

    // ===== GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: commit gate =====

    /// The owner binding lives in the GroupContext extensions, so a commit
    /// that touches them is refused whoever signs it: no role may rename the
    /// owner. A synthetic summary with no Add and no Remove isolates the rule
    /// from the Invite and Kick checks.
    #[test]
    fn commit_touching_group_context_extensions_is_unauthorized_for_every_role() {
        let ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let commit = |touches_gce: bool| min_ratchet::CommitAuthInfo {
            committer: vec![1; 32],
            added: Vec::new(),
            removed: Vec::new(),
            self_removed: Vec::new(),
            committer_signature_key: vec![1; 32],
            touches_gce,
            sender_is_member: true,
            proposals_on_allow_list: true,
            facts: None,
        };
        let any_target = |_: &[u8]| Role::Member;
        let roles = [Role::Owner, Role::Admin, Role::Member];

        let refused_plain: Vec<Role> = roles
            .into_iter()
            .filter(|role| authorize_commit(&commit(false), *role, ctx, any_target, None).is_err())
            .collect();
        assert!(
            refused_plain.is_empty(),
            "control: a commit with no Add, Remove or GCE is refused for {refused_plain:?}",
        );
        let allowed_gce: Vec<Role> = roles
            .into_iter()
            .filter(|role| authorize_commit(&commit(true), *role, ctx, any_target, None).is_ok())
            .collect();
        assert!(
            allowed_gce.is_empty(),
            "a GroupContextExtensions commit is authorized for {allowed_gce:?}",
        );
    }

    /// An external commit, and a commit carrying a proposal outside
    /// {Add, Remove, GCE} or sent by a non-member, are refused whatever the
    /// role. The summary has no Add, no Remove and no GCE, so the Invite and
    /// Kick checks cannot be what refuses it.
    #[test]
    fn external_or_off_list_commit_is_unauthorized_for_every_role() {
        let ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let commit =
            |sender_is_member: bool, proposals_on_allow_list: bool| min_ratchet::CommitAuthInfo {
                committer: vec![1; 32],
                added: Vec::new(),
                removed: Vec::new(),
                self_removed: Vec::new(),
                committer_signature_key: vec![1; 32],
                touches_gce: false,
                sender_is_member,
                proposals_on_allow_list,
                facts: None,
            };
        let any_target = |_: &[u8]| Role::Member;
        let roles = [Role::Owner, Role::Admin, Role::Member];
        let allowed = |info: &min_ratchet::CommitAuthInfo| -> Vec<Role> {
            roles
                .into_iter()
                .filter(|role| authorize_commit(info, *role, ctx, any_target, None).is_ok())
                .collect()
        };

        let control = allowed(&commit(true, true));
        assert_eq!(
            control.len(),
            roles.len(),
            "control: a member's commit on the allow-list is authorized for {control:?}",
        );
        let external = allowed(&commit(false, true));
        assert!(
            external.is_empty(),
            "an external commit is authorized for {} of {} roles: {external:?}",
            external.len(),
            roles.len(),
        );
        let off_list = allowed(&commit(true, false));
        assert!(
            off_list.is_empty(),
            "an off-list proposal is authorized for {} of {} roles: {off_list:?}",
            off_list.len(),
            roles.len(),
        );
    }

    /// The rows of the refusal table (`GROUP-ROLE-CERTS-V2`), read back
    /// off the code. Each refusal names itself. Every row is final,
    /// so none of them is a reason to queue the commit.
    #[test]
    fn every_refusal_names_its_design_table_row() {
        let ctx = GroupCtx {
            openness: Openness::Closed,
            kind: GroupKind::Group,
        };
        let owner_key = vec![9u8; 32];
        let base = |f: &dyn Fn(&mut min_ratchet::CommitAuthInfo)| {
            let mut info = min_ratchet::CommitAuthInfo {
                committer: vec![1; 32],
                added: Vec::new(),
                removed: Vec::new(),
                self_removed: Vec::new(),
                committer_signature_key: vec![1; 32],
                touches_gce: false,
                sender_is_member: true,
                proposals_on_allow_list: true,
                facts: None,
            };
            f(&mut info);
            info
        };
        let any_target = |_: &[u8]| Role::Member;

        // §6.5 rows 3, 4, 6, 7. Each is refused by a rule that reads no role,
        // so the verdict is the same at every role.
        let no_role_read: [(&str, CommitRefusal, min_ratchet::CommitAuthInfo); 4] = [
            (
                "row 3: sender is not a member",
                CommitRefusal::NotAMember,
                base(&|i| i.sender_is_member = false),
            ),
            (
                "row 4: proposal off the allow-list",
                CommitRefusal::OffListProposal,
                base(&|i| i.proposals_on_allow_list = false),
            ),
            (
                "row 6: touches GroupContextExtensions",
                CommitRefusal::TouchesGce,
                base(&|i| i.touches_gce = true),
            ),
            (
                "row 7: removes the binding owner",
                CommitRefusal::RemovesTheBindingOwner,
                base(&|i| i.removed = vec![vec![9u8; 32]]),
            ),
        ];
        for (row, expected, info) in &no_role_read {
            for role in [Role::Owner, Role::Admin, Role::Member] {
                assert_eq!(
                    authorize_commit(info, role, ctx, any_target, Some(owner_key.as_slice())),
                    Err(*expected),
                    "{row}: refused the same way at {role:?}",
                );
            }
        }

        // §6.5 rows 1-2: the rules that read the committer's role.
        let add = base(&|i| i.added = vec![vec![2u8; 32]]);
        let kick = base(&|i| i.removed = vec![vec![2u8; 32]]);
        for (row, info) in [
            ("row 1: Add without Invite", &add),
            ("row 2: Remove without Kick", &kick),
        ] {
            assert_eq!(
                authorize_commit(info, Role::Member, ctx, any_target, None),
                Err(CommitRefusal::NotPermitted),
                "{row}: refused by the committer's role",
            );
            // Live control on the same summary: the refusal is about the role
            // and nothing else, so a role that may act lands it.
            assert_eq!(
                authorize_commit(info, Role::Owner, ctx, any_target, None),
                Ok(()),
                "{row}: control — an owner is authorized",
            );
        }
    }

    /// The quota is per epoch, so a crowd filling one epoch cannot
    /// spend the slot of a link that belongs to another.
    ///
    /// This replaces the earlier `eviction_takes_from_the_actor_holding_the_most`:
    /// the rule it tested is gone, because "the busiest actor" is exactly what
    /// an honest chain looks like (`group_deferred_queue_sybil`).
    #[test]
    fn the_quota_is_per_epoch_and_a_full_epoch_leaves_the_others_open() {
        let entry = |actor: u8, epoch: u64, seq: u8| DeferredCommit {
            commit_bytes: vec![actor, seq],
            actor_dest: [actor; ADDRESS_LEN],
            actor_identity: [actor; ADDRESS_LEN],
            actor_sign_pub: [actor; ED25519_PUB_LEN],
            epoch,
            deferred_at_ms: 0,
        };
        // A crowd of distinct actors fills epoch 7 to its quota.
        let crowded: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_EPOCH_MAX)
            .map(|i| entry(i as u8, 7, i as u8))
            .collect();
        assert!(
            !has_room_for(&crowded, 7),
            "the contested epoch is full: {} of {DEFERRED_COMMITS_PER_EPOCH_MAX}",
            crowded.len(),
        );
        assert!(
            has_room_for(&crowded, 8),
            "the next epoch of the chain is untouched by the crowd",
        );
        // Live control: one entry short of the quota and the epoch is open, so
        // the two readings above are not one constant answering twice.
        let almost: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_EPOCH_MAX - 1)
            .map(|i| entry(i as u8, 7, i as u8))
            .collect();
        assert!(has_room_for(&almost, 7), "one short of the quota is room");

        // The group cap still bounds the total, however many epochs are used.
        let spread: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_GROUP_MAX)
            .map(|i| entry(i as u8, i as u64, i as u8))
            .collect();
        assert!(
            !has_room_for(&spread, 999),
            "a full queue refuses even an epoch nobody has used",
        );
    }

    /// A full cap yields to time. The bucket gives up only its own
    /// entries and only past [`DEFERRED_COMMIT_HOLD_MS`], the oldest first; a
    /// full queue gives up any entry past the window.
    #[test]
    fn a_slot_held_past_the_window_yields_to_a_newcomer() {
        let entry = |seq: u8, epoch: u64, at: i64| DeferredCommit {
            commit_bytes: vec![seq],
            actor_dest: [seq; ADDRESS_LEN],
            actor_identity: [seq; ADDRESS_LEN],
            actor_sign_pub: [seq; ED25519_PUB_LEN],
            epoch,
            deferred_at_ms: at,
        };
        let t0 = 1_000;
        let bucket = || -> VecDeque<DeferredCommit> {
            (0..DEFERRED_COMMITS_PER_EPOCH_MAX)
                .map(|i| entry(i as u8, 7, t0 + i as i64))
                .collect()
        };

        let mut young = bucket();
        assert!(
            !make_room_for(&mut young, 7, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
            "inside the window a full bucket refuses",
        );
        assert_eq!(young.len(), DEFERRED_COMMITS_PER_EPOCH_MAX);

        let mut stale = bucket();
        assert!(
            make_room_for(&mut stale, 7, t0 + DEFERRED_COMMIT_HOLD_MS),
            "past the window a full bucket yields",
        );
        assert_eq!(
            stale.iter().map(|d| d.commit_bytes[0]).collect::<Vec<_>>(),
            (1..DEFERRED_COMMITS_PER_EPOCH_MAX as u8).collect::<Vec<_>>(),
            "the oldest entry yielded, and only it",
        );

        // A stale entry of ANOTHER epoch does not open a full bucket.
        let mut other = bucket();
        other.push_front(entry(0xEE, 8, 0));
        assert!(
            !make_room_for(&mut other, 7, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
            "a full bucket yields only its own entries",
        );

        // A full queue, bucket open, no farther entry: the stale one yields.
        let mut full: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_GROUP_MAX)
            .map(|i| {
                entry(
                    i as u8,
                    i as u64 / DEFERRED_COMMITS_PER_EPOCH_MAX as u64,
                    t0,
                )
            })
            .collect();
        let above = DEFERRED_COMMITS_PER_GROUP_MAX as u64;
        assert!(
            !make_room_for(&mut full, above, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
            "control: inside the window a full queue refuses an entry above all",
        );
        assert!(
            make_room_for(&mut full, above, t0 + DEFERRED_COMMIT_HOLD_MS),
            "past the window a full queue yields",
        );
        assert_eq!(full.len(), DEFERRED_COMMITS_PER_GROUP_MAX - 1);
    }

    // ===== GROUP-ROLES S6b: welcome-owner TOFU-pin =====

    const PIN_KEY: [u8; ED25519_PUB_LEN] = [0xE1; ED25519_PUB_LEN];
    const PIN_GID: &[u8] = b"pinned-group";

    #[test]
    fn s6b_no_expectation_allows_any_owner() {
        // Не-QR join (нет ожиданий) → fallback: разрешаем любого owner'а
        // (опора на SEC-5 source-verify / S5 baseline). Non-regression для
        // существующих welcome-relay тестов.
        let reg = GroupRegistry::new();
        assert!(reg.welcome_owner_allowed(&[0xAA; ADDRESS_LEN], &PIN_KEY, PIN_GID));
        assert!(reg.welcome_owner_allowed(&[0x00; ADDRESS_LEN], b"whatever", b"whatever"));
    }

    #[test]
    fn s6b_expected_owner_allowed_other_rejected() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x11; ADDRESS_LEN];
        let relayer = [0x22; ADDRESS_LEN]; // a binding naming someone other than the inviter
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        assert_eq!(reg.expected_welcome_owner_count(), 1);
        // Честный welcome: inviter, его ключ и его группа → allow.
        assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
        // Подмена: relayer вписал себя owner'ом → fail-closed reject.
        assert!(!reg.welcome_owner_allowed(&relayer, &PIN_KEY, PIN_GID));
    }

    /// `GROUP-FABRICATED-IN-OWNERS-NAME`, чистая половина: адрес пина сходится,
    /// а ключ подписи — нет. Это ровно фабрикация: binding вправе поставить
    /// чужой адрес рядом со своим ключом, и до этой правки такой Welcome
    /// проходил.
    #[test]
    fn s6b_pinned_address_with_another_signing_key_is_refused() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x11; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        let forged = [0xE2; ED25519_PUB_LEN];
        assert!(!reg.welcome_owner_allowed(&inviter, &forged, PIN_GID));
        // Один бит: прибор различает ключи, а не длины.
        let mut off_by_one_bit = PIN_KEY;
        off_by_one_bit[0] ^= 0x01;
        assert!(!reg.welcome_owner_allowed(&inviter, &off_by_one_bit, PIN_GID));
        // Положительный контроль той же сцены.
        assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
    }

    /// `GROUP-FABRICATED-IN-OWNERS-NAME`, привязка к `gid` (NIT N-b): пин по
    /// одному приглашающему не смеет пускать в ЛЮБУЮ его группу.
    #[test]
    fn s6b_pinned_inviter_into_another_group_is_refused() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x11; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        assert!(!reg.welcome_owner_allowed(&inviter, &PIN_KEY, b"another-group"));
        // Пустой gid — не «сверку пропускаем», а просто не тот gid.
        assert!(!reg.welcome_owner_allowed(&inviter, &PIN_KEY, b""));
        assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
    }

    #[test]
    fn s6b_consume_on_join_clears_pin() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x33; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        reg.consume_expected_welcome_owner(&inviter);
        assert_eq!(reg.expected_welcome_owner_count(), 0);
        // После consume ожиданий нет → снова allow-any (fallback).
        assert!(reg.welcome_owner_allowed(&[0x44; ADDRESS_LEN], &PIN_KEY, PIN_GID));
    }

    #[test]
    fn s6b_expired_pin_pruned_by_gc() {
        let mut reg = GroupRegistry::new();
        let inviter = [0x55; ADDRESS_LEN];
        reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
        // До истечения TTL пин активен.
        let _ = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS - 1);
        assert_eq!(reg.expected_welcome_owner_count(), 1);
        assert!(!reg.welcome_owner_allowed(&[0x66; ADDRESS_LEN], &PIN_KEY, PIN_GID));
        // По истечении TTL — pruned ⇒ allow-any (ожидание протухло).
        let _ = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS);
        assert_eq!(reg.expected_welcome_owner_count(), 0);
        assert!(reg.welcome_owner_allowed(&[0x66; ADDRESS_LEN], &PIN_KEY, PIN_GID));
    }

    #[test]
    fn f10_consume_invite_token_unknown_returns_none() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let random_token = [0xFFu8; 32];
        assert!(
            alice_reg
                .consume_invite_token(&random_token, 2_000)
                .is_none(),
            "random token ⇒ None"
        );
    }

    #[test]
    fn f10_consume_invite_token_expired_returns_none() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let token = alice_reg.generate_invite_token(&gid, 1_000).expect("token");
        // PENDING_INVITE_TTL_MS = 1h; now_ms > expiry ⇒ stale.
        let after_expiry = 1_000 + PENDING_INVITE_TTL_MS + 1;
        assert!(
            alice_reg
                .consume_invite_token(&token, after_expiry)
                .is_none(),
            "expired token ⇒ None"
        );
    }

    #[test]
    fn f10_generate_invite_token_unknown_group_errors() {
        let mut alice_reg = GroupRegistry::new();
        let unknown_gid = b"no-such-group";
        let err = alice_reg.generate_invite_token(unknown_gid, 1_000);
        assert!(err.is_err());
    }

    #[test]
    fn f10_gc_expired_pending_also_prunes_qr_tokens() {
        let alice = PrivateIdentity::generate();
        let mut alice_store = min_store::Store::open_in_memory().unwrap();
        let mut alice_reg = GroupRegistry::new();
        let gid = alice_reg
            .create_group(&alice, &[], &mut alice_store, 1_000)
            .unwrap();
        let _t = alice_reg.generate_invite_token(&gid, 1_000).unwrap();
        assert_eq!(alice_reg.pending_qr_token_count(), 1);
        let _ = alice_reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS + 1);
        assert_eq!(
            alice_reg.pending_qr_token_count(),
            0,
            "gc должен удалить просроченный QR-token"
        );
    }

    #[test]
    fn f10_consume_invite_token_wrong_length_returns_none() {
        let mut alice_reg = GroupRegistry::new();
        let short = [0u8; 31];
        let long = [0u8; 33];
        assert!(alice_reg.consume_invite_token(&short, 1_000).is_none());
        assert!(alice_reg.consume_invite_token(&long, 1_000).is_none());
    }

    // ===== F-group-restart-restore unit tests =====

    #[test]
    fn restore_from_store_empty_returns_zero() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().expect("open");
        let mut reg = GroupRegistry::new();
        let n = reg.restore_from_store(&me, &store).expect("restore");
        assert_eq!(n, 0);
        assert_eq!(reg.group_count(), 0);
    }

    #[test]
    fn restore_from_store_recovers_active_group() {
        // (1) Create group в одной registry → persist в store.
        let me = PrivateIdentity::generate();
        let bob_dest = [9u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open");
        let mut reg1 = GroupRegistry::new();
        let gid = reg1
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create");
        assert_eq!(reg1.group_count(), 1);
        let persisted_version_before = reg1.groups.get(&gid).expect("entry").persisted_version;

        // (2) Drop reg1 (simulate process restart) → fresh registry.
        drop(reg1);
        let mut reg2 = GroupRegistry::new();
        assert_eq!(reg2.group_count(), 0, "fresh registry empty");

        // (3) Restore from same store → group returns.
        let n = reg2.restore_from_store(&me, &store).expect("restore");
        assert_eq!(n, 1);
        assert_eq!(reg2.group_count(), 1);
        assert!(reg2.am_member_of(&gid), "restored group_id matches");

        // (4) persisted_version + credential survive — для последующих
        // save_cas, чтобы rollback-protection не сломалась.
        let entry = reg2.groups.get(&gid).expect("restored entry");
        assert_eq!(entry.persisted_version, persisted_version_before);
        assert!(!entry.credential_pk.is_empty());
    }

    #[test]
    fn restore_from_store_skips_tombstone_row() {
        // Симулируем tombstone: save_cas с empty session_blob (то, что
        // `leave_group` записывает после выхода). Restore не должен
        // регистрировать активную entry.
        let me = PrivateIdentity::generate();
        let identity = Identity::from_min_identity(&me).expect("identity");
        let credential_pk = identity.credential_pubkey();
        let mut store = min_store::Store::open_in_memory().expect("open");
        // Прямой save: tombstone-blob = b"" (legacy/empty raw → decoder
        // вернёт empty session_blob), version=1, prev=true.
        store
            .mls_group_save(b"fake-tombstone-gid", &credential_pk, b"", 1, true)
            .expect("save tombstone");
        let mut reg = GroupRegistry::new();
        let n = reg.restore_from_store(&me, &store).expect("restore");
        assert_eq!(n, 0, "tombstone должен быть skipped");
        assert_eq!(reg.group_count(), 0);
    }

    #[test]
    fn restore_from_store_idempotent_double_call() {
        // Двойной restore — entry overwrites сам себя; group_count == 1.
        let me = PrivateIdentity::generate();
        let bob_dest = [11u8; ADDRESS_LEN];
        let mut store = min_store::Store::open_in_memory().expect("open");
        let mut reg1 = GroupRegistry::new();
        let _gid = reg1
            .create_group(&me, &[bob_dest], &mut store, 1_000)
            .expect("create");
        drop(reg1);
        let mut reg2 = GroupRegistry::new();
        let n1 = reg2.restore_from_store(&me, &store).expect("restore-1");
        let n2 = reg2.restore_from_store(&me, &store).expect("restore-2");
        assert_eq!(n1, 1);
        assert_eq!(n2, 1, "повторный restore тоже видит группу");
        assert_eq!(reg2.group_count(), 1, "не дублирует, overwrite");
    }

    // ─── F4-PREJOIN: кодек снимка ───────────────────────────────────────
    //
    // Разбор ручной, и это ровно тот класс, где срез уезжает молча. Поэтому
    // тесты идут парами: «полный round-trip» и «испорченное отвергается» —
    // один без другого доказывал бы половину.

    fn populated_snapshot() -> PrejoinSnapshot {
        PrejoinSnapshot {
            identity_state: Some(vec![0xAB; 37]),
            pending_invites: vec![(
                [0x11; ADDRESS_LEN],
                PendingInvite {
                    group_id: vec![1, 2, 3],
                    expires_at_ms: 1_700_000_000_000,
                    last_kp_req_ms: -5,
                },
            )],
            issued_keypackages: vec![(
                [0x22; ADDRESS_LEN],
                IssuedKeyPackage {
                    bytes: vec![9; 64],
                    minted_at_ms: 42,
                },
            )],
            outstanding_fanouts: vec![(
                vec![7, 7],
                vec![
                    OutstandingFanout {
                        target_cred: vec![0xC1; 32],
                        kind: FanoutKind::Welcome(vec![0xE1; 8].into()),
                        target_epoch: u64::MAX,
                        last_sent_ms: 1,
                        expires_at_ms: 2,
                    },
                    OutstandingFanout {
                        target_cred: vec![0xC2; 32],
                        kind: FanoutKind::Commit(Vec::new().into()),
                        target_epoch: 0,
                        last_sent_ms: i64::MIN,
                        expires_at_ms: i64::MAX,
                    },
                ],
            )],
            recent_welcomes: vec![([0x33; 32], 777)],
            pending_qr_tokens: vec![(
                [0x44; 32],
                PendingQrToken {
                    group_id: vec![5],
                    expires_at_ms: 9,
                },
            )],
            expected_welcome_owners: vec![(
                [0x55; ADDRESS_LEN],
                ExpectedWelcomeOwner {
                    signing_key: [0x66; ED25519_PUB_LEN],
                    group_id: vec![7, 8, 9],
                    expires_at_ms: 12_345,
                },
            )],
            pending_invite_offers: vec![(
                [0x77; ADDRESS_LEN],
                PendingInviteOffer {
                    welcome_bytes: vec![0x88; 96],
                    group_id: vec![10, 11],
                    owner_dest: [0x99; ADDRESS_LEN],
                    from_stranger: true,
                    superseded: u32::MAX,
                    expires_at_ms: -7,
                },
            )],
            unverified_owner_groups: vec![vec![12, 13], vec![14]],
        }
    }

    #[test]
    fn prejoin_blob_roundtrips_every_section() {
        let snap = populated_snapshot();
        let back = decode_prejoin_blob(&encode_prejoin_blob(&snap)).expect("decode");

        assert_eq!(back.identity_state, snap.identity_state);
        assert_eq!(back.pending_invites.len(), 1);
        assert_eq!(back.pending_invites[0].0, [0x11; ADDRESS_LEN]);
        assert_eq!(back.pending_invites[0].1.group_id, vec![1, 2, 3]);
        // Отрицательные метки времени переживают round-trip: `i64` едет через
        // `u64` побитово, а не через насыщение.
        assert_eq!(back.pending_invites[0].1.last_kp_req_ms, -5);
        assert_eq!(back.issued_keypackages[0].1.bytes, vec![9; 64]);
        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the held question and its
        // Welcome bytes, which are the only thing a "yes" can be executed
        // from.
        assert_eq!(back.pending_invite_offers.len(), 1);
        assert_eq!(back.pending_invite_offers[0].0, [0x77; ADDRESS_LEN]);
        assert_eq!(
            back.pending_invite_offers[0].1,
            snap.pending_invite_offers[0].1
        );
        assert_eq!(back.unverified_owner_groups, vec![vec![12, 13], vec![14]]);

        let (gid, queue) = &back.outstanding_fanouts[0];
        assert_eq!(gid, &vec![7, 7]);
        assert_eq!(queue.len(), 2);
        assert!(matches!(&queue[0].kind, FanoutKind::Welcome(b) if b[..] == [0xE1; 8]));
        assert!(matches!(&queue[1].kind, FanoutKind::Commit(b) if b.is_empty()));
        assert_eq!(queue[0].target_epoch, u64::MAX);
        assert_eq!(queue[1].last_sent_ms, i64::MIN);
        assert_eq!(queue[1].expires_at_ms, i64::MAX);
        assert_eq!(back.recent_welcomes, vec![([0x33; 32], 777)]);
        assert_eq!(back.pending_qr_tokens[0].1.group_id, vec![5]);
        assert_eq!(
            back.expected_welcome_owners,
            vec![(
                [0x55; ADDRESS_LEN],
                ExpectedWelcomeOwner {
                    signing_key: [0x66; ED25519_PUB_LEN],
                    group_id: vec![7, 8, 9],
                    expires_at_ms: 12_345,
                }
            )]
        );
    }

    /// A snapshot written before the role messages were retired
    /// still decodes; its role-change and certificate retries are dropped and
    /// the rows after them are read in place.
    #[test]
    fn prejoin_blob_drops_retired_role_fanouts() {
        let snap = populated_snapshot();
        // Retired rows exist only in snapshots written before v4.
        let blob = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
        let cred = [0xC2u8; 32];
        let at = blob
            .windows(cred.len())
            .position(|w| w == cred)
            .expect("the commit row's target_cred")
            + cred.len();
        assert_eq!(blob[at], FANOUT_TAG_COMMIT, "control: the row's tag byte");

        for retired in [FANOUT_TAG_ROLE_CHANGE, FANOUT_TAG_ROLE_CERT] {
            let mut legacy = blob.clone();
            legacy[at] = retired;
            let back = decode_prejoin_blob(&legacy).expect("decode legacy");
            let (_, queue) = &back.outstanding_fanouts[0];
            assert_eq!(
                queue.len(),
                1,
                "tag 0x{retired:02x}: the retired row is dropped"
            );
            assert!(matches!(&queue[0].kind, FanoutKind::Welcome(_)));
            assert_eq!(
                back.recent_welcomes, snap.recent_welcomes,
                "later rows read in place"
            );
            assert_eq!(back.unverified_owner_groups, snap.unverified_owner_groups);
        }
    }

    /// A node upgraded from a v3 snapshot keeps its queue: the format
    /// changed, the sections did not.
    #[test]
    fn prejoin_blob_reads_v3() {
        let snap = populated_snapshot();
        let v3 = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
        assert_eq!(&v3[..PREJOIN_BLOB_MAGIC_V3.len()], PREJOIN_BLOB_MAGIC_V3);
        let back = decode_prejoin_blob(&v3).expect("decode v3");
        let (_, queue) = &back.outstanding_fanouts[0];
        let (_, want) = &snap.outstanding_fanouts[0];
        assert_eq!(queue.len(), want.len());
        for (got, want) in queue.iter().zip(want) {
            assert_eq!(got.kind, want.kind);
            assert_eq!(got.target_cred, want.target_cred);
        }
        assert_eq!(back.unverified_owner_groups, snap.unverified_owner_groups);
    }

    /// One invite's Commit goes to every existing member. v3 wrote it once
    /// per row, so the snapshot grew as n × commit(n); v4 writes it once and
    /// the rows come back sharing one `Arc`.
    #[test]
    fn prejoin_blob_writes_a_shared_commit_once() {
        const TARGETS: usize = 50;
        const COMMIT_LEN: usize = 4096;
        let commit: Arc<[u8]> = vec![0xCC; COMMIT_LEN].into();
        let queue: Vec<OutstandingFanout> = (0..TARGETS)
            .map(|i| OutstandingFanout {
                target_cred: vec![i as u8; 32],
                kind: FanoutKind::Commit(commit.clone()),
                target_epoch: 3,
                last_sent_ms: 0,
                expires_at_ms: 1,
            })
            .collect();
        let snap = PrejoinSnapshot {
            outstanding_fanouts: vec![(vec![1], queue)],
            ..PrejoinSnapshot::default()
        };

        let v4 = encode_prejoin_blob(&snap);
        let v3 = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
        // Control: the old format does carry n copies, so the bound below
        // is a statement about v4 and not about a small commit.
        assert!(v3.len() > TARGETS * COMMIT_LEN, "v3: {} bytes", v3.len());
        assert!(
            v4.len() < 2 * COMMIT_LEN,
            "v4 must hold the commit once, got {} bytes for {TARGETS} rows",
            v4.len()
        );

        let back = decode_prejoin_blob(&v4).expect("decode v4");
        let (_, rows) = &back.outstanding_fanouts[0];
        assert_eq!(rows.len(), TARGETS);
        let FanoutKind::Commit(first) = &rows[0].kind else {
            panic!("row 0 must be a Commit");
        };
        assert_eq!(first[..], commit[..]);
        assert!(rows.iter().all(|r| match &r.kind {
            FanoutKind::Commit(b) => Arc::ptr_eq(b, first),
            FanoutKind::Welcome(_) => false,
        }));
    }

    #[test]
    fn prejoin_blob_rejects_payload_index_past_the_table() {
        let snap = populated_snapshot();
        let mut blob = encode_prejoin_blob(&snap);
        // The Commit row is the second one and names payload 1 of 2.
        let cred = [0xC2u8; 32];
        let at = blob
            .windows(cred.len())
            .position(|w| w == cred)
            .expect("the commit row's target_cred")
            + cred.len()
            + 1;
        assert_eq!(blob[at..at + 4], 1u32.to_be_bytes(), "control: index 1");
        blob[at..at + 4].copy_from_slice(&2u32.to_be_bytes());
        let err = match decode_prejoin_blob(&blob) {
            Err(e) => e,
            Ok(_) => panic!("an index past the table must be rejected"),
        };
        assert!(format!("{err}").contains("payload 2"), "{err}");
    }

    #[test]
    fn empty_prejoin_blob_roundtrips() {
        let back = decode_prejoin_blob(&encode_prejoin_blob(&PrejoinSnapshot::default()))
            .expect("пустой снимок — законное состояние узла до первого kp_req");
        assert!(back.identity_state.is_none());
        assert!(back.pending_invites.is_empty());
    }

    #[test]
    fn prejoin_blob_rejects_foreign_magic() {
        let mut blob = encode_prejoin_blob(&populated_snapshot());
        blob[0] = b'X';
        assert!(decode_prejoin_blob(&blob).is_err());
    }

    #[test]
    fn prejoin_blob_rejects_truncation_at_every_length() {
        // Обрыв на ЛЮБОЙ длине обязан быть ошибкой, а не половиной снимка:
        // частично разобранный снимок молча потерял бы приглашения.
        for format in [PrejoinFormat::V3, PrejoinFormat::V4] {
            let blob = encode_prejoin_blob_as(&populated_snapshot(), format);
            for cut in 0..blob.len() {
                assert!(
                    decode_prejoin_blob(&blob[..cut]).is_err(),
                    "{format:?}: обрыв на {cut} байтах разобрался как валидный снимок"
                );
            }
            assert!(
                decode_prejoin_blob(&blob).is_ok(),
                "{format:?}: целый — разбирается"
            );
        }
    }

    #[test]
    fn prejoin_blob_rejects_trailing_bytes() {
        let mut blob = encode_prejoin_blob(&populated_snapshot());
        blob.push(0x00);
        assert!(
            decode_prejoin_blob(&blob).is_err(),
            "хвост за концом снимка — признак чужого/битого blob'а"
        );
    }

    /// `WITH-CAPACITY`-класс: число записей приходит из blob'а, и раздутый `u32`
    /// не имеет права стать `Vec::with_capacity`. Контрольная рука — честный
    /// снимок с непустыми секциями (тест выше) обязан проходить.
    #[test]
    fn prejoin_blob_rejects_inflated_count() {
        let mut blob = encode_prejoin_blob(&PrejoinSnapshot::default());
        // Первая секция после магии и флага identity — счётчик pending_invites.
        let at = PREJOIN_BLOB_MAGIC_V4.len() + 1;
        blob[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let err = match decode_prejoin_blob(&blob) {
            Err(e) => e,
            Ok(_) => panic!("раздутый счётчик обязан быть отвергнут"),
        };
        assert!(
            format!("{err}").contains("записей"),
            "ошибка обязана называть причину, а не быть безымянным обрывом: {err}"
        );
    }
}
