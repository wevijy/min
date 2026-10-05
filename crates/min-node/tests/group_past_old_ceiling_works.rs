#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-SIZE-CEILING-IS-SILENT` шаг 2: группа, собранная ЗА прежним
//! потолком, работает.
//!
//! Прежний потолок — 34 участника (`probe_welcome_cap_group_size`: Welcome
//! 35-го = 8238 Б против `MAX_WELCOME_BYTES` = 8192). Приёмка этого шага —
//! не «Welcome уехал», а рабочая группа: новичок расшифровывает сообщения
//! остальных, остальные — его, и следующий Commit применяют все.
//!
//! Сцена гоняет НАСТОЯЩИЙ залп добавления через кодек в обе стороны:
//! `build_mls_add_burst` → байты → `parse_carried` → `handle_welcome` /
//! `apply_commit_for_group`. Так рука утверждает, что провод донёс артефакт,
//! а не что реестр умеет складывать числа.
//!
//! **Контрфакт встроен**: тот же залп, разобранный строгим `parse`
//! (потолки одиночного пакета), обязан отдать пустые поля — то есть ровно
//! вчерашнее поведение. Зелёный контрфакт значил бы, что приёмка смотрит не
//! на тот механизм.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

/// Group size to assemble, owner included. Past the 34-member ceiling the
/// single-packet cap used to impose, and past it by enough that the last few
/// Welcomes are all over that cap rather than one borderline case.
const GROUP_SIZE: usize = 41;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// One member of the assembled group: its own registry and store.
struct Member {
    id: PrivateIdentity,
    reg: GroupRegistry,
    store: min_store::Store,
}

impl Member {
    fn new() -> Self {
        Self {
            id: PrivateIdentity::generate(),
            reg: GroupRegistry::new(),
            store: min_store::Store::open_in_memory().expect("store"),
        }
    }
}

/// What one Add produced, as it goes on the wire.
struct Added {
    burst: Vec<u8>,
    welcome_len: usize,
    commit_len: usize,
}

#[test]
fn a_group_past_the_old_ceiling_still_talks() {
    let owner = PrivateIdentity::generate();
    let owner_dest = lxmf_dest(&owner);
    let owner_sign = owner.public().sign_pub_bytes();
    let mut owner_store = min_store::Store::open_in_memory().expect("store");
    let mut owner_reg = GroupRegistry::new();

    let mut members: Vec<Member> = (0..GROUP_SIZE - 1).map(|_| Member::new()).collect();
    let gid = owner_reg
        .create_group(
            &owner,
            &[lxmf_dest(&members[0].id)],
            &mut owner_store,
            1_000,
        )
        .expect("create_group");

    // Справка об исполнении: сколько добавлений прошло через провод и
    // сколько из них были ЗА прежним потолком.
    let mut over_old_cap = 0usize;
    let mut last: Option<Added> = None;

    for i in 0..members.len() {
        let src = lxmf_dest(&members[i].id);
        if i > 0 {
            owner_reg
                .register_pending_invite(&owner, &gid, src, 2_000)
                .expect("pending invite");
        }
        let kp = {
            let m = &mut members[i];
            m.reg
                .handle_kp_request(&m.id, owner.public().hash(), 1_000)
                .expect("kp_req")
        };
        let out = owner_reg
            .handle_kp_response(src, &kp, &mut owner_store)
            .expect("kp_resp")
            .expect("Some");
        if (out.welcome_bytes.len() as u64) > min_lxmf::MAX_WELCOME_BYTES {
            over_old_cap += 1;
        }

        // На провод — тем же сборщиком, что и продакшн.
        let burst = min_lxmf::build_mls_add_burst(
            &owner,
            src,
            1_700_000_000.0,
            &src,
            &out.welcome_bytes,
            &gid,
            &out.commit_bytes,
            &[src; min_lxmf::WELCOME_FORWARDERS],
        )
        .expect("залп обязан собираться за прежним потолком");
        let added = Added {
            welcome_len: out.welcome_bytes.len(),
            commit_len: out.commit_bytes.len(),
            burst,
        };

        // Новичок читает СВОЙ Welcome из залпа, как это делает приёмный путь
        // носителя (`handle_incoming_group_meta_pushing` → `parse_carried`).
        let parsed = min_lxmf::parse_carried(&added.burst).expect("parse burst");
        let relay = parsed
            .welcome_relay
            .as_ref()
            .expect("залп обязан нести welcome_relay");
        assert_eq!(
            relay.welcome_bytes, out.welcome_bytes,
            "Welcome обязан пережить провод байт-в-байт"
        );
        {
            let m = &mut members[i];
            m.reg
                .handle_welcome(&m.id, &relay.welcome_bytes, None, &mut m.store)
                .expect("join from the carried Welcome");
        }

        // Старые члены применяют Commit из того же залпа.
        let commit = parsed
            .mls_commit
            .as_ref()
            .expect("залп обязан нести mls_commit");
        assert_eq!(
            commit, &out.commit_bytes,
            "Commit пережил провод байт-в-байт"
        );
        for m in members.iter_mut().take(i) {
            m.reg
                .apply_commit_for_group(
                    &m.id,
                    commit,
                    &owner_dest,
                    &owner_dest,
                    &owner_sign,
                    &mut m.store,
                    0,
                )
                .expect("apply commit")
                .expect("commit обязан примениться у старого члена");
        }
        last = Some(added);
    }

    let last = last.expect("хотя бы одно добавление");
    println!(
        "group size {GROUP_SIZE}: last welcome={} B, last commit={} B, \
         adds over the old {} B cap: {over_old_cap}",
        last.welcome_len,
        last.commit_len,
        min_lxmf::MAX_WELCOME_BYTES,
    );
    assert!(
        over_old_cap >= 5,
        "сцена обязана уйти за прежний потолок с запасом, а не задеть его \
         краем: {over_old_cap} добавлений за cap'ом"
    );

    // --- Контрфакт: строгий разбор того же залпа теряет Welcome.
    //
    // Режется ровно та половина, что переросла свой потолок: Welcome 9504 Б
    // против 8192, Commit 4130 Б — под своим cap'ом и уцелел. Залп без
    // Welcome'а — это и есть вчерашнее поведение: новичку приезжает пакет,
    // из которого вступать нечем.
    let strict = min_lxmf::parse(&last.burst).expect("parse не падает");
    assert!(
        (last.welcome_len as u64) > min_lxmf::MAX_WELCOME_BYTES
            && (last.commit_len as u64) <= min_lxmf::MAX_COMMIT_BYTES,
        "сцена обязана быть той, про которую контрфакт: welcome за cap'ом, \
         commit под своим"
    );
    assert!(
        strict.welcome_relay.is_none(),
        "потолок одиночного пакета обязан вырезать Welcome — иначе рука \
         меряет не тот механизм"
    );
    assert!(
        strict.mls_commit.is_some(),
        "Commit под своим cap'ом обязан уцелеть и у строгого разбора: \
         контрфакт про Welcome, а не про «строгий разбор теряет всё»"
    );

    // --- 1. Новичок читает сообщения группы.
    let newcomer = members.len() - 1;
    let text = b"the group outgrew its field and kept talking";
    let ct = owner_reg
        .session_mut(&gid)
        .expect("owner session")
        .encrypt(text)
        .expect("encrypt");
    let got = members[newcomer]
        .reg
        .session_mut(&gid)
        .expect("newcomer session")
        .decrypt(&ct)
        .expect("новичок обязан расшифровать сообщение владельца");
    assert_eq!(got, text);

    // --- 2. Остальные читают сообщения новичка.
    let reply = b"and the newcomer is heard by the rest";
    let ct = members[newcomer]
        .reg
        .session_mut(&gid)
        .expect("newcomer session")
        .encrypt(reply)
        .expect("encrypt");
    for probe in [0usize, newcomer / 2] {
        let got = members[probe]
            .reg
            .session_mut(&gid)
            .expect("member session")
            .decrypt(&ct)
            .expect("старый член обязан расшифровать сообщение новичка");
        assert_eq!(got, reply, "member {probe}");
    }

    // --- 3. Следующий Commit применяют все, и разговор продолжается.
    let mut extra = Member::new();
    let extra_src = lxmf_dest(&extra.id);
    owner_reg
        .register_pending_invite(&owner, &gid, extra_src, 3_000)
        .expect("pending invite");
    let kp = extra
        .reg
        .handle_kp_request(&extra.id, owner.public().hash(), 1_000)
        .expect("kp_req");
    let out = owner_reg
        .handle_kp_response(extra_src, &kp, &mut owner_store)
        .expect("kp_resp")
        .expect("Some");
    let burst = min_lxmf::build_mls_add_burst(
        &owner,
        extra_src,
        1_700_000_100.0,
        &extra_src,
        &out.welcome_bytes,
        &gid,
        &out.commit_bytes,
        &[extra_src; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("залп");
    let parsed = min_lxmf::parse_carried(&burst).expect("parse burst");
    let commit = parsed.mls_commit.as_ref().expect("mls_commit");
    extra
        .reg
        .handle_welcome(
            &extra.id,
            &parsed.welcome_relay.as_ref().expect("relay").welcome_bytes,
            None,
            &mut extra.store,
        )
        .expect("join");
    for m in members.iter_mut() {
        m.reg
            .apply_commit_for_group(
                &m.id,
                commit,
                &owner_dest,
                &owner_dest,
                &owner_sign,
                &mut m.store,
                0,
            )
            .expect("apply commit")
            .expect("новый Commit обязан примениться у КАЖДОГО");
    }
    let after = b"still one group after the next commit";
    let ct = members[newcomer]
        .reg
        .session_mut(&gid)
        .expect("newcomer session")
        .encrypt(after)
        .expect("encrypt");
    for reader in [0usize, newcomer / 2] {
        assert_eq!(
            members[reader]
                .reg
                .session_mut(&gid)
                .expect("member session")
                .decrypt(&ct)
                .expect("группа обязана остаться одной после следующего Commit'а"),
            after,
        );
    }
    assert_eq!(
        extra
            .reg
            .session_mut(&gid)
            .expect("extra session")
            .decrypt(&ct)
            .expect("свежий член обязан читать группу"),
        after,
    );
}
