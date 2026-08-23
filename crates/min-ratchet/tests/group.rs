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
//! архитектурных решений (см. RATCHET-1 entry в IMPROVEMENTS.md).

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
