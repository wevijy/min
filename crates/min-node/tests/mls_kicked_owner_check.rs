//! SEC-1 P1: `min:mls_kicked`-handler в `node.rs:617-680` обязан
//! проверить, что `lxmf.source_hash == owner_dest_hash` группы (carry
//! `[F9-kicked-sender-must-be-owner]`). До SEC-1 P1 любой verified
//! member мог forge-kick'нуть другого member'а из группы.
//!
//! Тест юнит-уровня: дёргаем `GroupRegistry::group_owner_dest_hash` +
//! параллельно симулируем mls_kicked policy-проверку, которую делает
//! handler в node.rs (sender==owner ИЛИ drop). Покрытие:
//! - happy-path: owner-as-sender → check passes;
//! - forge: non-owner-as-sender → check rejects (group state intact);
//! - legacy: entry с owner_dest_hash=None → fail-closed drop.

use min_identity::ADDRESS_LEN;
use min_node::group_session::GroupRegistry;

fn make_store(tag: &str) -> min_store::Store {
    let dir = std::env::temp_dir().join(format!(
        "min-sec1-mls-kicked-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir tmp");
    min_store::Store::open(dir.join("registry.db"), None).expect("open store")
}

/// Зеркало policy-проверки из `node.rs` (F9 S3 + SEC-1 P1) — изолированная
/// pure-функция. Возвращает `true`, если kicked-hint следует применить,
/// `false` — drop.
fn mls_kicked_check_passes(
    reg: &GroupRegistry,
    group_id: &[u8],
    source_hash: [u8; ADDRESS_LEN],
) -> bool {
    if !reg.am_member_of(group_id) {
        return false; // не наша группа — drop (forge-protection)
    }
    match reg.group_owner_dest_hash(group_id) {
        Some(owner) if owner == source_hash => true,
        Some(_) => false, // не owner — drop (SEC-1 P1)
        None => false,    // legacy без owner — fail-closed drop
    }
}

/// LXMF dest_hash для `me` — зеркало приватного хелпера в `node.rs` для
/// производства owner-hash вне registry'а.
fn owner_dest_for(me: &min_identity::PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

#[test]
fn happy_path_owner_kick_accepted() {
    let owner_id = min_identity::PrivateIdentity::generate();
    let mut store = make_store("happy");
    let mut reg = GroupRegistry::new();
    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let gid = reg
        .create_group(&owner_id, &initial_members, &mut store, 0)
        .expect("create_group");

    let owner_dh = owner_dest_for(&owner_id);
    assert_eq!(
        reg.group_owner_dest_hash(&gid),
        Some(owner_dh),
        "create_group должен зафиксировать owner_dest_hash"
    );
    assert!(
        mls_kicked_check_passes(&reg, &gid, owner_dh),
        "kicked от owner'а должен пройти check"
    );
    assert_eq!(reg.group_count(), 1, "registry intact");
}

#[test]
fn forge_path_non_owner_kick_rejected() {
    let owner_id = min_identity::PrivateIdentity::generate();
    let mut store = make_store("forge");
    let mut reg = GroupRegistry::new();
    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let gid = reg
        .create_group(&owner_id, &initial_members, &mut store, 0)
        .expect("create_group");

    // Attacker (любой другой verified member) пытается выслать mls_kicked.
    let attacker = [0xAAu8; ADDRESS_LEN];
    assert!(
        !mls_kicked_check_passes(&reg, &gid, attacker),
        "kicked от non-owner'а должен быть отвергнут (SEC-1 P1)"
    );
    // Group state не тронут — registry всё ещё имеет нашу группу.
    assert_eq!(reg.group_count(), 1, "registry intact после forge attempt");
    assert!(reg.am_member_of(&gid), "membership не должно быть тронуто");
}

#[test]
fn legacy_entry_without_owner_fail_closed() {
    // Симулируем legacy: handle_welcome'нутая entry без `inviter_dest_hash`
    // (старый дев-state'ы с V1/V2-blob'ом, или welcomed-member до P1 пишет
    // owner=None). Любой kicked → drop (fail-closed).
    let owner_id = min_identity::PrivateIdentity::generate();
    let bob_id = min_identity::PrivateIdentity::generate();

    // Сначала Alice создаёт группу и приглашает Bob'а.
    let bob_dh = owner_dest_for(&bob_id);
    let mut alice_store = make_store("legacy-alice");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_store = make_store("legacy-bob");
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&owner_id, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");
    // Bob генерит KP в СВОЕЙ registry (private init-key оседает в bob_reg).
    let kp = bob_reg
        .handle_kp_request(&bob_id, owner_id.public().hash(), 1_000)
        .expect("kp_request");
    let kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some");

    // Bob делает handle_welcome БЕЗ inviter_dest_hash (None) — симулирует
    // legacy / pre-P1 wiring.
    bob_reg
        .handle_welcome(&bob_id, &kp_out.welcome_bytes, None, &mut bob_store)
        .expect("welcome");
    assert_eq!(
        bob_reg.group_owner_dest_hash(&gid),
        None,
        "legacy: owner_dest_hash=None ожидается"
    );

    // Любой sender (даже реальный owner) НЕ пройдёт check — fail-closed.
    let real_owner_dh = owner_dest_for(&owner_id);
    assert!(
        !mls_kicked_check_passes(&bob_reg, &gid, real_owner_dh),
        "legacy entry без owner ⇒ kicked drop'ается (fail-closed)"
    );
    let attacker = [0xBBu8; ADDRESS_LEN];
    assert!(
        !mls_kicked_check_passes(&bob_reg, &gid, attacker),
        "forge на legacy entry тоже drop'ается"
    );

    // Group state Bob'а не тронут.
    assert!(bob_reg.am_member_of(&gid));
    assert_eq!(bob_reg.group_count(), 1);
}

#[test]
fn welcomed_member_records_inviter_as_owner() {
    // SEC-1 P1: handle_welcome с `Some(inviter)` записывает owner. После
    // welcome'а Bob знает реального owner'а и kicked-check для него pass'ит.
    let owner_id = min_identity::PrivateIdentity::generate();
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob_dh = owner_dest_for(&bob_id);
    let owner_dh = owner_dest_for(&owner_id);

    let mut alice_store = make_store("welcomed-alice");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_store = make_store("welcomed-bob");
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&owner_id, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(&bob_id, owner_id.public().hash(), 1_000)
        .expect("kp_request");
    let kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some");

    // P1 wiring: node.rs передаёт `Some(lxmf.source_hash)`, что = owner_dh.
    bob_reg
        .handle_welcome(
            &bob_id,
            &kp_out.welcome_bytes,
            Some(owner_dh),
            &mut bob_store,
        )
        .expect("welcome");

    assert_eq!(
        bob_reg.group_owner_dest_hash(&gid),
        Some(owner_dh),
        "welcomed-member записал inviter как owner"
    );
    assert!(
        mls_kicked_check_passes(&bob_reg, &gid, owner_dh),
        "kicked от owner'а проходит check"
    );
    let attacker = [0xCCu8; ADDRESS_LEN];
    assert!(
        !mls_kicked_check_passes(&bob_reg, &gid, attacker),
        "kicked от attacker'а отвергается"
    );
}
