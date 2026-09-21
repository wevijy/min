#![allow(clippy::print_stdout)]
//! `GROUP-SIZE-CEILING-IS-SILENT`: how many members a group holds before its
//! Welcome outgrows the field that carries it.
//!
//! The number is walked, not extrapolated. The owner adds members one at a
//! time and the Welcome handed to the n-th newcomer is measured; the ceiling
//! is the largest n whose Welcome still fits the cap offered to it. Design
//! §7.2 walked the same scene by hand and named 35 members at 8152 B against
//! `MAX_WELCOME_BYTES` = 8192; this file is that hand, in the tree.
//!
//! Slow by construction (one MLS Add per member, each with its own provider),
//! so it is `#[ignore]`d and run by name.

use min_identity::PrivateIdentity;
use min_node::group_session::GroupRegistry;

/// Сколько добавлений проходит прогон. Больше обоих потолков носимой формы:
/// рука обязана ПЕРЕЙТИ каждый из них, иначе «потолок не достигнут» и
/// «потолка нет» выглядят одинаково.
const MEMBERS_WALKED: usize = 170;

/// One walk of the scene: `welcome[i]` / `commit[i]` are the artifacts the
/// owner produced when adding the (i + 2)-th member (owner included).
struct Walk {
    welcome: Vec<usize>,
    commit: Vec<usize>,
}

/// Add `members` members to a fresh owned group, one at a time, and record
/// the artifact sizes. Newcomers do **not** join: the probe measures what the
/// owner emits, which is what the field has to carry.
fn walk_group(members: usize) -> Walk {
    let owner = PrivateIdentity::generate();
    let mut owner_store = min_store::Store::open_in_memory().expect("store");
    let mut owner_reg = GroupRegistry::new();

    let joiners: Vec<PrivateIdentity> = (0..members).map(|_| PrivateIdentity::generate()).collect();
    let gid = owner_reg
        .create_group(
            &owner,
            &[joiners[0].public().hash()],
            &mut owner_store,
            1_000,
        )
        .expect("create_group");

    let mut walk = Walk {
        welcome: Vec::with_capacity(members),
        commit: Vec::with_capacity(members),
    };
    for (i, m) in joiners.iter().enumerate() {
        let src = m.public().hash();
        if i > 0 {
            owner_reg
                .register_pending_invite(&owner, &gid, src, 2_000)
                .expect("pending invite");
        }
        let mut reg = GroupRegistry::new();
        let kp = reg
            .handle_kp_request(m, owner.public().hash(), 1_000)
            .expect("kp_req");
        let out = owner_reg
            .handle_kp_response(src, &kp, &mut owner_store)
            .expect("kp_resp")
            .expect("Some");
        walk.welcome.push(out.welcome_bytes.len());
        walk.commit.push(out.commit_bytes.len());
    }
    walk
}

/// The largest group size (owner included) whose Welcome is still `<= cap`,
/// plus the Welcome at that size and at the size after it.
fn ceiling_for(walk: &[usize], cap: u64) -> (usize, usize, usize) {
    let last = walk
        .iter()
        .rposition(|&len| (len as u64) <= cap)
        .expect("some size fits the cap");
    assert!(
        last + 1 < walk.len(),
        "прогон не дошёл до потолка {cap} — число было бы «не видно», а не «нет»"
    );
    (last + 2, walk[last], walk[last + 1])
}

#[test]
#[ignore = "walks a group member by member; run by name"]
fn probe_welcome_cap_group_size() {
    let walk = walk_group(MEMBERS_WALKED);
    for (i, (w, c)) in walk.welcome.iter().zip(walk.commit.iter()).enumerate() {
        println!("n={:>3} welcome={:>6} commit={:>6}", i + 2, w, c);
    }
    // Справка об исполнении: сколько добавлений рука реально провела.
    println!("adds walked: {}", walk.welcome.len());
    assert_eq!(walk.welcome.len(), MEMBERS_WALKED);

    // Прежний потолок — тот, что задавало поле одиночного пакета.
    let (n_single, at_single, over_single) =
        ceiling_for(&walk.welcome, min_lxmf::MAX_WELCOME_BYTES);
    println!(
        "CEILING single-packet cap={} largest_n={n_single} welcome_at_n={at_single} \
         welcome_at_n_plus_1={over_single}",
        min_lxmf::MAX_WELCOME_BYTES,
    );

    // Сегодняшний — тот, что задаёт носимая форма. Считаются ОБА поля:
    // Welcome и Commit едут одним залпом, и группу останавливает тот, чей
    // потолок ближе.
    let (n_w, at_w, over_w) = ceiling_for(&walk.welcome, min_lxmf::MAX_WELCOME_CARRIED_BYTES);
    let (n_c, at_c, over_c) = ceiling_for(&walk.commit, min_lxmf::MAX_COMMIT_CARRIED_BYTES);
    println!(
        "CEILING carried welcome cap={} largest_n={n_w} at={at_w} next={over_w}",
        min_lxmf::MAX_WELCOME_CARRIED_BYTES,
    );
    println!(
        "CEILING carried commit  cap={} largest_n={n_c} at={at_c} next={over_c}",
        min_lxmf::MAX_COMMIT_CARRIED_BYTES,
    );
    println!("CEILING carried group size = {}", n_w.min(n_c));

    // Пины: числа названы замером и краснеют, когда уезжают.
    assert_eq!(
        (n_single, at_single, over_single),
        (34, 8027, 8238),
        "прежний потолок (cap одиночного пакета)",
    );
    assert_eq!(
        (n_w, at_w, over_w),
        (160, 34_757, 34_968),
        "потолок носимого Welcome'а",
    );
    assert_eq!(
        (n_c, at_c, over_c),
        (164, 14_286, 14_368),
        "потолок носимого Commit'а",
    );
    // Приговор задачи одним числом: сколько участников держит группа сегодня.
    assert_eq!(n_w.min(n_c), 160, "потолок группы по носимой форме");
    assert!(
        n_w.min(n_c) > n_single * 4,
        "шаг 2 обязан поднять потолок кратно, а не на несколько членов",
    );
}
