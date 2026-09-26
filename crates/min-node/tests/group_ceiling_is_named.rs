#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-SIZE-CEILING-IS-SILENT` шаг 1: группа, переросшая поле-носитель,
//! обязана сказать об этом отправителю.
//!
//! До этой правки owner добавлял 35-го участника, `encode_payload` вырезал
//! `min:mls_welcome` по cap'у и отдавал валидный пустой meta-LXMF. Наружу
//! это выглядело как отправленное приглашение: ни ошибки, ни счётчика, ни
//! строки в логе на продакшн-пути — новичок просто не появлялся.
//!
//! Рука идёт по продакшн-пути (`handle_incoming_group_meta` ← `min:kp_resp`),
//! а не по реестру: и событие, и счётчик живут там.
//!
//! **Отрицательный контроль встроен в ту же руку**: до потолка обе величины
//! обязаны стоять на нуле. Без него ненулевая дельта у 35-го добавления
//! могла бы означать фоновый шум сцены, а не пройденный гейт.
//!
//! TASK-142 raised the carried ceiling from 160 to 588 members, and the arm
//! left the gate: 170 adds took 44.7 s in debug. Hence `#[ignore]` and a run
//! by name, 96 s in release on 2026-09-25:
//! `cargo test --release -p min-node --test group_ceiling_is_named -- --ignored`.
//!
//! Past TASK-142 the Commit binds first, not the Welcome. The refusal now
//! comes before the commit merges, so a refused add also leaves the member
//! count where it was — the arm checks that as well: sent after the merge,
//! the over-cap Commit left the owner alone on a new epoch.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::{handle_incoming_group_meta, EventSink, Metrics, NodeEvent};
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use tokio::sync::mpsc;

struct MockTransport(Arc<Mutex<Vec<Vec<u8>>>>);

impl Transport for MockTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.0.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.0.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// A path table holding exactly one peer: only the newcomer has to resolve,
/// and an empty existing-member set keeps the burst to a single send per
/// round (the fan-out pacing between recipients would otherwise dominate).
fn path_with(who: &PublicIdentity, dest: [u8; ADDRESS_LEN]) -> PathTable {
    let mut table = PathTable::new();
    table.seed(
        dest,
        PathEntry {
            public_identity: who.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
    table
}

/// One `min:kp_resp` as the receive path hands it up.
fn kp_resp_outcome(sender: &PrivateIdentity, to: [u8; ADDRESS_LEN], kp: &[u8]) -> LxmfOutcome {
    let wire = min_lxmf::build_kp_response(sender, to, 2.0, kp);
    let parsed = min_lxmf::parse(&wire).expect("parse kp_resp");
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify kp_resp");
    LxmfOutcome::from_parsed(parsed, /* verified = */ true)
}

/// What the n-th add produced: whether the sender was told the invite failed,
/// and how far the over-cap counter moved on that one add.
/// Сколько добавлений проводит рука. Больше потолка носимой формы (588
/// участников по Commit'у, 621 по Welcome'у, замер 2026-09-25), иначе
/// «отказа нет» и «до отказа не дошли» выглядят одинаково.
const ADDS_WALKED: usize = 640;

struct Round {
    members_before: usize,
    invite_failed: Option<String>,
    refused_delta: u64,
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "walks past the ~620-member ceiling; run by name in --release"]
async fn past_the_ceiling_the_sender_is_told_and_the_counter_moves() {
    let owner = PrivateIdentity::generate();
    let owner_dest = lxmf_dest(&owner);
    let mut owner_store = min_store::Store::open_in_memory().expect("store");
    let mut owner_reg = GroupRegistry::new();
    let metrics = Arc::new(Metrics::default());
    let transport = MockTransport(Arc::new(Mutex::new(Vec::new())));

    let joiners: Vec<PrivateIdentity> = (0..ADDS_WALKED)
        .map(|_| PrivateIdentity::generate())
        .collect();
    let gid = owner_reg
        .create_group(&owner, &[lxmf_dest(&joiners[0])], &mut owner_store, 1_000)
        .expect("create_group");

    let mut rounds: Vec<Round> = Vec::with_capacity(joiners.len());
    let mut members = 0usize;
    for (i, m) in joiners.iter().enumerate() {
        let src = lxmf_dest(m);
        if i > 0 {
            owner_reg
                .register_pending_invite(&owner, &gid, src, 2_000)
                .expect("pending invite");
        }
        let mut reg = GroupRegistry::new();
        let kp = reg
            .handle_kp_request(m, owner.public().hash(), 1_000)
            .expect("kp_req");

        let (events_tx, mut events_rx) = mpsc::channel(256);
        let sink = Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics)));
        let before = metrics.group_meta_refused_over_cap.load(Ordering::Relaxed);
        let path = path_with(&m.public(), src);
        handle_incoming_group_meta(
            min_node::Clock::real(),
            &sink,
            &mut owner_store,
            &owner,
            &transport,
            &path,
            &mut owner_reg,
            &kp_resp_outcome(m, owner_dest, &kp),
            &mut Default::default(),
        )
        .await;
        drop(sink);

        let mut invite_failed = None;
        while let Ok(ev) = events_rx.try_recv() {
            if let NodeEvent::GroupMemberInviteFailed { reason, .. } = ev {
                invite_failed = Some(reason);
            }
        }
        let refused = invite_failed.is_some();
        rounds.push(Round {
            members_before: members + 1,
            invite_failed,
            refused_delta: metrics.group_meta_refused_over_cap.load(Ordering::Relaxed) - before,
        });
        // Справка об исполнении: принятое добавление обязано РАСТИТЬ реестр,
        // иначе рука меряет отказ, до которого сцена так и не дошла. Отказанное
        // обязано оставить его как был: отказ случился до merge'а.
        if !refused {
            members += 1;
        }
        assert_eq!(
            owner_reg.other_members_credentials(&gid).len(),
            members,
            "добавление {i} (отказ: {refused}): реестр не совпал со счётом принятых"
        );
    }

    // Справка об исполнении: сколько добавлений рука реально провела.
    println!("rounds walked: {}", rounds.len());
    let first_refusal = rounds
        .iter()
        .find(|r| r.invite_failed.is_some())
        .unwrap_or_else(|| {
            panic!("группа обязана упереться в потолок внутри {ADDS_WALKED} добавлений")
        });
    println!(
        "first refusal at members_before={} reason={:?} delta={}",
        first_refusal.members_before, first_refusal.invite_failed, first_refusal.refused_delta
    );

    // 1. Отказ НАЗВАН: событие несёт и длину, и cap, иначе показать
    //    пользователю нечего.
    let reason = first_refusal.invite_failed.as_deref().unwrap();
    assert!(
        reason.contains("commit too large")
            && reason.contains(&format!("{}", min_lxmf::MAX_COMMIT_CARRIED_BYTES)),
        "reason обязан называть cap, и первым упирается Commit: {reason}"
    );

    // 2. Счётчик движется ровно на тех добавлениях, где отказ, и стоит на
    //    нуле на всех остальных. Ноль без этой пары значил бы «не видно».
    for r in &rounds {
        assert_eq!(
            r.refused_delta,
            u64::from(r.invite_failed.is_some()),
            "members_before={}: счётчик и событие обязаны совпадать",
            r.members_before
        );
    }

    // 3. Отрицательный контроль: до потолка ни одного отказа. Сцена реальная
    //    (настоящие MLS-артефакты), поэтому число не назначается, а
    //    проверяется на порядок — группа обязана держать сотни.
    assert!(
        first_refusal.members_before >= 550,
        "потолок уехал вниз: первый отказ уже на {} членах",
        first_refusal.members_before
    );
    let refusals = rounds.iter().filter(|r| r.invite_failed.is_some()).count();
    assert_eq!(
        refusals,
        rounds.len() - (first_refusal.members_before - 1),
        "за потолком отказ обязан быть у КАЖДОГО добавления, а не у первого"
    );
}
