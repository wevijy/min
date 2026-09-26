// SPDX-License-Identifier: Apache-2.0
//! A-S3: групповая ratchet-сессия N>2 + remove с проверкой forward-secrecy.
//!
//! Цели:
//! - доказать что MLS TreeKEM ratchet работает на 3+ участниках при
//!   последовательном Add (Alice ⇒ +Bob ⇒ +Charlie), включая обязательную
//!   проводку `apply_commit` существующим членам при каждом Add;
//! - доказать forward-secrecy на Remove: после `remove_member_by_identity`
//!   удалённый участник НЕ способен расшифровать application-сообщения
//!   следующих эпох (epoch rotate ⇒ нет TreeKEM-секрета).
//!
//! Persistence (out-of-process reload) и group-PQ-PSK (распространение
//! одинакового hybrid-секрета на N>2 — pairwise PQXDH vs distributed
//! secret-sharing) — осознанные **carries** A-S3, требуют отдельных
//! архитектурных решений (записаны carries задачи RATCHET-1).

use min_ratchet::{CommitAuthInfo, Identity, RatchetError, Session};

#[test]
fn three_party_round_trip() {
    // Сценарий: Alice создаёт группу, добавляет Bob, затем Charlie.
    // Bob ОБЯЗАН apply_commit'нуть Add(Charlie) — иначе застрянет в epoch-1
    // и не прочтёт сообщения epoch-2.
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");

    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    // Epoch 0 → 1: Alice создаёт группу и добавляет Bob.
    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");

    // Epoch 1 → 2: Alice добавляет Charlie. Bob ДОЛЖЕН применить commit.
    let add_charlie = alice.add_member(&charlie_kp).expect("invite charlie");
    bob.apply_commit(&add_charlie.commit)
        .expect("bob applies Add(charlie)");
    let mut charlie =
        Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("charlie joins");

    // Все трое теперь в epoch-2. Перекрёстная связь по всем парам.
    let ct = alice.encrypt(b"all-three").expect("alice encrypts");
    let pt_b = bob.decrypt(&ct).expect("bob decrypts");
    let pt_c = charlie.decrypt(&ct).expect("charlie decrypts");
    assert_eq!(pt_b, b"all-three");
    assert_eq!(pt_c, b"all-three");

    let ct = bob.encrypt(b"from bob").expect("bob encrypts");
    let pt_a = alice.decrypt(&ct).expect("alice decrypts");
    let pt_c = charlie.decrypt(&ct).expect("charlie decrypts");
    assert_eq!(pt_a, b"from bob");
    assert_eq!(pt_c, b"from bob");

    let ct = charlie.encrypt(b"from charlie").expect("charlie encrypts");
    let pt_a = alice.decrypt(&ct).expect("alice decrypts");
    let pt_b = bob.decrypt(&ct).expect("bob decrypts");
    assert_eq!(pt_a, b"from charlie");
    assert_eq!(pt_b, b"from charlie");
}

#[test]
fn remove_member_blocks_forward_secrecy() {
    // Сценарий: 3-party группа, Alice удаляет Charlie, Bob applies commit.
    // После remove'а:
    //  - Alice и Bob в epoch-3, продолжают общаться;
    //  - Charlie остался в epoch-2 — application-сообщения epoch-3 для него
    //    шифруются под другой sender-data secret ⇒ decrypt должен упасть
    //    (или панично сломаться на codec-уровне — мы ловим оба варианта
    //    через `catch_unwind`: openmls 0.8.1 несёт `debug_assert!(false)` на
    //    пути AEAD-decrypt fail, и production оборачивает оба входа —
    //    `apply_commit_gated` и `Session::decrypt` — тем же приёмом).
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");

    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("+bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");

    let add_charlie = alice.add_member(&charlie_kp).expect("+charlie");
    bob.apply_commit(&add_charlie.commit)
        .expect("bob apply +charlie");
    let mut charlie =
        Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("charlie joins");

    // Sanity: epoch-2 общение работает для всех.
    let ct = alice.encrypt(b"pre-remove").expect("ct");
    assert_eq!(bob.decrypt(&ct).expect("bob"), b"pre-remove");
    assert_eq!(charlie.decrypt(&ct).expect("charlie"), b"pre-remove");

    // Epoch-2 → 3: Alice удаляет Charlie. Bob применяет commit.
    let remove_commit = alice
        .remove_member_by_identity(b"charlie")
        .expect("alice removes charlie");
    bob.apply_commit(&remove_commit).expect("bob apply remove");

    // Сообщение в epoch-3: Alice → Bob OK, Alice → Charlie должно провалиться.
    let ct = alice.encrypt(b"post-remove").expect("ct");
    assert_eq!(
        bob.decrypt(&ct).expect("bob still reads"),
        b"post-remove",
        "оставшиеся участники продолжают читать"
    );

    let charlie_result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| charlie.decrypt(&ct)));
    match charlie_result {
        Ok(Ok(_)) => panic!("removed Charlie НЕ должен расшифровать epoch-3 сообщение"),
        Ok(Err(_)) | Err(_) => { /* ожидаемо: либо graceful error, либо openmls 0.8.1 AEAD-assert-panic */
        }
    }
}

#[test]
fn five_party_smoke() {
    // Дополнительный smoke на больший размер (5) — чтобы убедиться что
    // последовательные Add'ы с проводкой apply_commit масштабируются.
    let alice_id = Identity::new(b"alice").expect("alice");
    let others_labels = [b"u1".as_slice(), b"u2", b"u3", b"u4"];
    let others_ids: Vec<Identity> = others_labels
        .iter()
        .map(|l| Identity::new(l).expect("id"))
        .collect();
    let others_kp: Vec<Vec<u8>> = others_ids
        .iter()
        .map(|id| id.keypackage().expect("kp"))
        .collect();

    let mut alice = Session::create_group(alice_id).expect("alice");
    let mut joined: Vec<Session> = Vec::new();

    for (i, id) in others_ids.into_iter().enumerate() {
        let artifacts = alice.add_member(&others_kp[i]).expect("add");
        for existing in joined.iter_mut() {
            existing.apply_commit(&artifacts.commit).expect("apply add");
        }
        let session = Session::join_from_welcome(id, &artifacts.welcome).expect("join");
        joined.push(session);
    }

    // Alice → все.
    let ct = alice.encrypt(b"broadcast").expect("encrypt");
    for (idx, s) in joined.iter_mut().enumerate() {
        let pt = s.decrypt(&ct).unwrap_or_else(|e| {
            panic!("u{} cannot decrypt: {e}", idx + 1);
        });
        assert_eq!(pt, b"broadcast");
    }
}

// ── HUNT-C2: apply_commit_gated authz-примитив ──────────────────────────────

#[test]
fn apply_commit_gated_rejection_does_not_advance_epoch() {
    // Отказ authorize срабатывает ДО merge_staged_commit ⇒ epoch/членство
    // группы НЕ продвигаются (staged-commit отброшен). Отдельно: allow-путь
    // применяет commit — доказан positive-control'ом в
    // `three_party_round_trip` (apply_commit = gated(|_|true)).
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let epoch_before = bob.current_epoch();

    let add_charlie = alice.add_member(&charlie_kp).unwrap();

    // gate → false ⇒ Unauthorized, epoch не двигается.
    let err = bob
        .apply_commit_gated(&add_charlie.commit, |_| false)
        .unwrap_err();
    assert!(
        matches!(err, RatchetError::Unauthorized),
        "отказ должен вернуть Unauthorized, получено {err:?}"
    );
    assert_eq!(
        bob.current_epoch(),
        epoch_before,
        "reject не должен продвигать epoch (merge не вызван)"
    );
}

#[test]
fn commit_auth_info_reports_add_target() {
    // Add-commit несёт непустой committer + один added, removed пуст.
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();

    let mut committer = Vec::new();
    let mut added_len = usize::MAX;
    let mut removed_len = usize::MAX;
    bob.apply_commit_gated(&add_charlie.commit, |info| {
        committer = info.committer.clone();
        added_len = info.added.len();
        removed_len = info.removed.len();
        true
    })
    .unwrap();
    assert!(!committer.is_empty(), "committer credential присутствует");
    assert_eq!(added_len, 1, "ровно один added (charlie)");
    assert_eq!(removed_len, 0, "add-commit ничего не удаляет");
}

#[test]
fn commit_auth_info_removed_others_excludes_committer() {
    // Self-leave (removed == committer) исключается из removed_others ⇒
    // caller не требует Kick-права на self-действие.
    let info = CommitAuthInfo {
        committer: vec![1, 2, 3],
        added: vec![],
        removed: vec![vec![1, 2, 3], vec![9, 9]],
        self_removed: vec![],
        committer_signature_key: vec![],
        touches_gce: false,
        sender_is_member: true,
        proposals_on_allow_list: true,
        facts: None,
    };
    let others: Vec<&[u8]> = info.removed_others().collect();
    assert_eq!(
        others,
        vec![&[9u8, 9u8][..]],
        "committer-self исключён, чужой remove остаётся"
    );
    assert!(!info.has_add());
}

/// `RATCHET-IDENTITY-NEW-SELF-IN-ROSTER`: в группе из троих каждый видит
/// РОВНО двух других, и себя среди них нет.
///
/// Сцена намеренно собрана на [`Identity::new`], который кладёт в credential
/// произвольную метку, а не байты Ed25519-pubkey. Прежний self-фильтр сравнивал
/// credential с `credential_pubkey()` (то есть с pubkey подписанта) и на такой
/// identity себя не узнавал: в списке рассылки оказывалась собственная запись,
/// и групповое сообщение уходило в том числе самому себе. В production
/// (`from_min_identity`) обе величины совпадают, поэтому дефект был не виден —
/// но конвенция «в credential лежит pubkey» ниоткуда не следует, и держать на
/// ней корректность рассылки нельзя.
#[test]
fn roster_excludes_self_even_when_credential_is_not_the_pubkey() {
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");

    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");

    let add_charlie = alice.add_member(&charlie_kp).expect("invite charlie");
    bob.apply_commit(&add_charlie.commit)
        .expect("bob applies Add(charlie)");
    let charlie =
        Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("charlie joins");

    for (label, session) in [
        (&b"alice"[..], &alice),
        (&b"bob"[..], &bob),
        (&b"charlie"[..], &charlie),
    ] {
        let others = session.other_members_credentials();
        let shown = String::from_utf8_lossy(label).into_owned();
        assert_eq!(
            others.len(),
            2,
            "{shown}: в группе из троих других ровно двое, получено {others:?}"
        );
        assert!(
            !others.contains(&label.to_vec()),
            "{shown}: собственная запись не имеет права попасть в список рассылки, \
             иначе сообщение уходит самому себе; получено {others:?}"
        );
    }
}

// ── GROUP-SELF-REMOVE-NO-PROPOSAL: добровольный выход через Proposal ─────────

/// Полный путь self-leave'а: Bob шлёт Remove-proposal на свой лист, Alice и
/// Charlie ставят его в очередь, Alice накрывает commit'ом, Charlie применяет.
/// Проверяется исполнение КАЖДОГО перехода, а не «не упало»: возврат
/// `apply_self_leave_proposal` (credential уходящего), непустой commit из
/// `commit_pending_proposals`, продвинутая epoch, состав ростера после и
/// forward-secrecy у ушедшего.
#[test]
fn self_leave_proposal_round_trip() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    bob.apply_commit(&add_charlie.commit).unwrap();
    let mut charlie = Session::join_from_welcome(charlie_id, &add_charlie.welcome).unwrap();
    let epoch_before = alice.current_epoch();

    // Bob уходит сам. Proposal НЕ продвигает его epoch — до commit'а он ещё
    // полноправный член.
    let proposal = bob.propose_self_leave().expect("bob proposes self-leave");
    assert_eq!(
        bob.current_epoch(),
        epoch_before,
        "proposal не продвигает epoch у автора"
    );

    // Proposal идёт ВСЕМ оставшимся: commit накроет его по ссылке, и член,
    // не видевший оригинала, commit не проверит.
    let leaver_at_alice = alice
        .apply_self_leave_proposal(&proposal)
        .expect("alice queues bob's leave");
    let leaver_at_charlie = charlie
        .apply_self_leave_proposal(&proposal)
        .expect("charlie queues bob's leave");
    assert_eq!(leaver_at_alice, b"bob".to_vec(), "credential уходящего");
    assert_eq!(leaver_at_charlie, b"bob".to_vec());
    assert_eq!(
        alice.current_epoch(),
        epoch_before,
        "queued proposal сам по себе epoch не двигает"
    );

    // Alice накрывает очередь commit'ом.
    let commit = alice
        .commit_pending_proposals()
        .expect("alice commits pending")
        .expect("очередь была непуста ⇒ commit есть");
    assert_eq!(
        alice.current_epoch(),
        epoch_before + 1,
        "commit продвинул epoch у коммиттера"
    );
    assert!(
        alice
            .commit_pending_proposals()
            .expect("повторный вызов")
            .is_none(),
        "очередь исчерпана ⇒ пустой commit не создаётся"
    );

    charlie.apply_commit(&commit).expect("charlie applies");
    bob.apply_commit(&commit).expect("bob applies own removal");
    assert_eq!(charlie.current_epoch(), epoch_before + 1);

    // Ростер после выхода: у Alice остался ровно Charlie.
    let alice_roster = alice.other_members_credentials();
    assert_eq!(
        alice_roster,
        vec![b"charlie".to_vec()],
        "bob вышел из дерева, charlie остался"
    );

    // Forward-secrecy: следующая epoch недоступна ушедшему, доступна оставшемуся.
    let ct = alice.encrypt(b"after-leave").unwrap();
    assert_eq!(charlie.decrypt(&ct).unwrap(), b"after-leave");
    assert!(
        bob.decrypt(&ct).is_err(),
        "ушедший не читает сообщения следующей epoch"
    );
}

/// Authz-половина: commit, накрывающий ЧУЖОЙ self-leave, не должен читаться
/// как Kick — иначе добровольный выход требовал бы у коммиттера прав, которых
/// у него может не быть.
#[test]
fn self_leave_commit_reads_as_leave_not_kick() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    bob.apply_commit(&add_charlie.commit).unwrap();
    let mut charlie = Session::join_from_welcome(charlie_id, &add_charlie.welcome).unwrap();

    let proposal = bob.propose_self_leave().unwrap();
    alice.apply_self_leave_proposal(&proposal).unwrap();
    charlie.apply_self_leave_proposal(&proposal).unwrap();
    let commit = alice.commit_pending_proposals().unwrap().unwrap();

    let mut saw_gate = false;
    let mut removed = Vec::new();
    let mut self_removed = Vec::new();
    let mut kicked: Vec<Vec<u8>> = Vec::new();
    charlie
        .apply_commit_gated(&commit, |info| {
            saw_gate = true;
            removed = info.removed.clone();
            self_removed = info.self_removed.clone();
            kicked = info.removed_others().map(<[u8]>::to_vec).collect();
            true
        })
        .expect("charlie applies leave-commit");
    assert!(saw_gate, "gate исполнился (не «не упало»)");
    assert_eq!(removed, vec![b"bob".to_vec()], "bob удаляется commit'ом");
    assert_eq!(
        self_removed,
        vec![b"bob".to_vec()],
        "источник Remove-proposal'а = сам удаляемый ⇒ self_removed"
    );
    assert!(
        kicked.is_empty(),
        "добровольный выход не требует Kick-прав, получено {kicked:?}"
    );
}

/// Негативный контроль к предыдущему: ПРИНУДИТЕЛЬНОЕ удаление после правки
/// по-прежнему читается как Kick. Без него `self_removed`-фильтр мог бы
/// оказаться сплошным и молча снять авторизацию с настоящих удалений.
#[test]
fn forced_remove_still_reads_as_kick() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    bob.apply_commit(&add_charlie.commit).unwrap();

    let remove_commit = alice.remove_member_by_identity(b"charlie").unwrap();

    let mut self_removed_len = usize::MAX;
    let mut kicked: Vec<Vec<u8>> = Vec::new();
    bob.apply_commit_gated(&remove_commit, |info| {
        self_removed_len = info.self_removed.len();
        kicked = info.removed_others().map(<[u8]>::to_vec).collect();
        true
    })
    .expect("bob applies forced remove");
    assert_eq!(self_removed_len, 0, "чужое удаление — не self-leave");
    assert_eq!(
        kicked,
        vec![b"charlie".to_vec()],
        "принудительное удаление по-прежнему требует Kick-прав"
    );
}

/// Fail-closed: в очередь pending-proposal'ов пускается только self-remove.
/// Commit, поданный как proposal, отвергается И очередь остаётся пустой —
/// иначе `commit_pending_proposals` применил бы к дереву что попало.
#[test]
fn apply_self_leave_proposal_rejects_non_proposal() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    // Commit НЕ применяем: он должен быть текущей epoch'и, иначе openmls
    // отвергнет его раньше нашего различителя и проверка станет ложной.
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    let epoch_before = bob.current_epoch();

    // Add-commit — не proposal.
    let err = bob
        .apply_self_leave_proposal(&add_charlie.commit)
        .unwrap_err();
    assert!(
        matches!(err, RatchetError::UnsupportedContent),
        "commit в роли proposal'а ⇒ UnsupportedContent, получено {err:?}"
    );
    assert_eq!(
        bob.current_epoch(),
        epoch_before,
        "отвергнутый вход не мутировал группу"
    );

    // Мусор — не MLS-сообщение.
    let err = bob
        .apply_self_leave_proposal(b"not-an-mls-message")
        .unwrap_err();
    assert!(
        matches!(err, RatchetError::Codec(_)),
        "битые байты ⇒ Codec, получено {err:?}"
    );

    assert!(
        bob.commit_pending_proposals().unwrap().is_none(),
        "ни один отвергнутый вход не попал в очередь"
    );
}

/// `removed_others()` вычитает `self_removed` точечно, а не сплошняком.
#[test]
fn commit_auth_info_removed_others_excludes_self_removed_only() {
    let info = CommitAuthInfo {
        committer: b"alice".to_vec(),
        added: vec![],
        removed: vec![b"bob".to_vec(), b"mallory".to_vec()],
        self_removed: vec![b"bob".to_vec()],
        committer_signature_key: vec![],
        touches_gce: false,
        sender_is_member: true,
        proposals_on_allow_list: true,
        facts: None,
    };
    let others: Vec<&[u8]> = info.removed_others().collect();
    assert_eq!(
        others,
        vec![&b"mallory"[..]],
        "ушедший сам исключён, удалённый чужой волей остался"
    );
}

/// `add_member_within`: an Add over the caller's carrier is cleared, not
/// merged. The epoch and the member list stay, the same KeyPackage then adds
/// under a cap that fits, and the member who was already in follows it.
#[test]
fn add_over_the_carrier_is_refused_before_the_merge() {
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");
    let epoch_before = alice.current_epoch();
    let members_before = alice.other_members_credentials();

    // A one-byte commit cap: no real Commit fits it.
    match alice.add_member_within(&charlie_kp, usize::MAX, 1) {
        Err(RatchetError::AddTooLarge {
            welcome_len,
            commit_len,
        }) => assert!(welcome_len > 0 && commit_len > 1, "both lengths named"),
        Err(other) => panic!("expected AddTooLarge, got {other:?}"),
        Ok(_) => panic!("a commit over the cap must be refused"),
    }
    assert_eq!(
        alice.current_epoch(),
        epoch_before,
        "a refused add leaves the epoch"
    );
    assert_eq!(
        alice.other_members_credentials(),
        members_before,
        "and the members"
    );

    // Control: the pending commit is gone, so the next add is a clean one.
    let add_charlie = alice
        .add_member_within(&charlie_kp, usize::MAX, usize::MAX)
        .expect("the same KeyPackage adds under a cap that fits");
    assert_eq!(alice.current_epoch(), epoch_before + 1);
    bob.apply_commit(&add_charlie.commit)
        .expect("bob follows the add that did merge");
    let ct = alice.encrypt(b"after").expect("alice encrypts");
    assert_eq!(bob.decrypt(&ct).expect("bob decrypts"), b"after");
}
