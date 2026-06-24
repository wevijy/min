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

use min_ratchet::{Identity, Session};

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
    //    через `catch_unwind` по carry [A-S1-openmls-panic-on-aead-fail]).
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
