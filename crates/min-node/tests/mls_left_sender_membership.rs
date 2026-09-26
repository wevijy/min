// SPDX-License-Identifier: Apache-2.0
//! SEC-1 F8 hardening: `min:mls_left`-handler в `node.rs` (арм `(4c)`
//! `handle_incoming_group_meta`) обязан
//! отбросить hint от узла, который **не** числится текущим членом группы.
//! До F8 hardening любой verified
//! LXMF-узел вне группы G мог послать `mls_left{group_id=G}` и
//! спровоцировать у получателя бесполезный UI-event GroupMemberLeft
//! о не-члене.
//!
//! Тест юнит-уровня: дёргаем `GroupRegistry::is_member` + параллельно
//! симулируем sender-membership policy-проверку, которую делает handler
//! в node.rs (am_member_of && is_member ИЛИ drop). Покрытие:
//! - happy-path (owner-side): owner добавил Bob через kp_response →
//!   bob_dh ∈ map → mls_left от bob_dh принимается.
//! - happy-path (welcomed-member-side): Bob welcomed Alice'ой → у Bob
//!   owner_dest_hash = alice.identity_hash (production wiring через
//!   `Some(lxmf.source_hash)` в node.rs:446) → mls_left от Alice
//!   принимается через identity_hash branch в is_member.
//! - forge: посторонний dest_hash+identity_hash (не owner, не в map) → drop.
//! - forge для unknown group_id: am_member_of fail-early → drop.

use min_identity::ADDRESS_LEN;
use min_node::group_session::GroupRegistry;

fn make_store(tag: &str) -> min_store::Store {
    let dir = std::env::temp_dir().join(format!(
        "min-sec1-mls-left-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir tmp");
    min_store::Store::open(dir.join("registry.db"), None).expect("open store")
}

/// LXMF dest_hash для `me` — зеркало приватного хелпера в `node.rs` /
/// `group_session.rs` для производства dest_hash вне registry'а.
fn lxmf_dest_for(me: &min_identity::PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

/// Зеркало policy-проверки из `node.rs` (F8 S2 + SEC-1 F8) — изолированная
/// pure-функция. Возвращает `true`, если mls_left следует применить
/// (emit GroupMemberLeft), `false` — drop.
fn mls_left_check_passes(
    reg: &GroupRegistry,
    group_id: &[u8],
    sender_dest: &[u8; ADDRESS_LEN],
    sender_identity_hash: &[u8; ADDRESS_LEN],
) -> bool {
    if !reg.am_member_of(group_id) {
        return false; // не наша группа — drop (forge-protection)
    }
    reg.is_member(group_id, sender_dest, sender_identity_hash) // SEC-1 F8
}

#[test]
fn happy_path_owner_side_mls_left_from_known_member_accepted() {
    // Alice (owner) добавила Bob через kp_response → Bob ∈ dest_hash_map.
    // Bob шлёт mls_left → Alice (owner) принимает hint через dest_hash_map.
    let alice = min_identity::PrivateIdentity::generate();
    let bob = min_identity::PrivateIdentity::generate();
    let bob_dh = lxmf_dest_for(&bob);
    let bob_id_hash = bob.public().hash();

    let mut alice_store = make_store("owner-happy-alice");
    let mut alice_reg = GroupRegistry::new();
    // Bob использует свой registry только для генерации KP (private
    // init-key оседает в bob_reg.identity.provider.storage()).
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");

    // Bob отвечает KP → Alice кладёт его в dest_hash_map.
    let kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_request");
    let _kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some welcome");

    assert!(
        alice_reg.is_member(&gid, &bob_dh, &bob_id_hash),
        "Bob после kp_resp должен быть в dest_hash_map (owner-side roster)"
    );
    assert!(
        mls_left_check_passes(&alice_reg, &gid, &bob_dh, &bob_id_hash),
        "mls_left от Bob'а (known member) проходит check"
    );
}

#[test]
fn happy_path_welcomed_member_accepts_mls_left_from_owner() {
    // Bob (welcomed) знает только owner_dest_hash.
    //
    // ⚠️ The scene checks the LEGACY branch, not today's production path.
    // Today the joiner stores in `owner_dest_hash` the LXMF delivery dest
    // named by the Welcome's owner binding (`GroupRegistry::handle_welcome`),
    // not `lxmf.source_hash`. The identity_hash fed here is the kind of hash
    // the old wiring wrote, and the test is green because `is_member`
    // tolerates both. The branch stays on purpose (old records), but it no
    // longer describes what production does.
    let alice = min_identity::PrivateIdentity::generate();
    let bob = min_identity::PrivateIdentity::generate();
    let alice_dh = lxmf_dest_for(&alice);
    let alice_id_hash = alice.public().hash();
    let bob_dh = lxmf_dest_for(&bob);

    let mut alice_store = make_store("welcomed-alice");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_store = make_store("welcomed-bob");
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_request");
    let kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some");

    // Легаси-вид хеша (см. шапку теста): identity_hash отправителя welcome'а.
    bob_reg
        .handle_welcome(
            &bob,
            &kp_out.welcome_bytes,
            Some(alice_id_hash),
            &mut bob_store,
        )
        .expect("welcome");

    assert!(
        bob_reg.is_member(&gid, &alice_dh, &alice_id_hash),
        "Bob (welcomed) должен распознавать Alice через identity_hash branch"
    );
    assert!(
        mls_left_check_passes(&bob_reg, &gid, &alice_dh, &alice_id_hash),
        "mls_left от owner'а (Alice) проходит check у welcomed-member"
    );
}

#[test]
fn forge_path_non_member_mls_left_rejected() {
    // Alice владелец группы (без других членов). Атакер (не member) шлёт
    // mls_left{group_id=this_group} → ДОЛЖЕН drop'нуться, без emit'а
    // GroupMemberLeft. Атакер имеет валидные LXMF-парам (dest_hash +
    // identity_hash), но не присутствует ни в roster, ни как owner.
    let alice = min_identity::PrivateIdentity::generate();
    let mut alice_store = make_store("forge");
    let mut alice_reg = GroupRegistry::new();

    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let gid = alice_reg
        .create_group(&alice, &initial_members, &mut alice_store, 0)
        .expect("create_group");

    // Attacker = валидный LXMF-узел, но не член группы.
    let attacker_dest = [0xAAu8; ADDRESS_LEN];
    let attacker_id = [0xBBu8; ADDRESS_LEN];
    assert!(
        !alice_reg.is_member(&gid, &attacker_dest, &attacker_id),
        "attacker не в roster ни по dest_hash, ни по identity_hash"
    );
    assert!(
        !mls_left_check_passes(&alice_reg, &gid, &attacker_dest, &attacker_id),
        "mls_left от non-member'а должен быть отвергнут (SEC-1 F8)"
    );
    assert_eq!(
        alice_reg.group_count(),
        1,
        "registry intact после forge attempt"
    );
    assert!(
        alice_reg.am_member_of(&gid),
        "membership не должно быть тронуто"
    );
}

#[test]
fn unknown_group_id_rejected_early() {
    // mls_left для group_id, в которой мы вообще не состоим — am_member_of
    // отбрасывает (forge-protection первой линии, уже работало до F8
    // hardening; убеждаемся что не регрессировало).
    let alice = min_identity::PrivateIdentity::generate();
    let mut alice_store = make_store("unknown");
    let mut alice_reg = GroupRegistry::new();

    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let _gid = alice_reg
        .create_group(&alice, &initial_members, &mut alice_store, 0)
        .expect("create_group");

    let unknown_gid = b"unknown-group-id";
    let attacker_dest = [0xBBu8; ADDRESS_LEN];
    let attacker_id = [0xCCu8; ADDRESS_LEN];
    assert!(
        !mls_left_check_passes(&alice_reg, unknown_gid, &attacker_dest, &attacker_id),
        "mls_left для unknown group_id — drop (am_member_of fail-early)"
    );
}
