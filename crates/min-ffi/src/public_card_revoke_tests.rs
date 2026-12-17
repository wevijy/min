// SPDX-License-Identifier: Apache-2.0
use super::*;

/// One byte of label, so the secret sits right before `name_len ‖ name`.
const LABEL: &str = "A";

fn secret_of(card: &[u8]) -> [u8; 32] {
    let end = card.len() - 1 - LABEL.len();
    card[end - 32..end].try_into().expect("32 bytes")
}

/// A revocation a running node has not drained yet leaves the card in the
/// store. An export in that window must mint another secret: handing the
/// stored one out again would bring the revoked card back when the node
/// drains the two commands in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_behind_an_undrained_revocation_mints_anew() {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-public-card-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("config dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
        .expect("NodeApi::new");
    api.identity_create("alice".into(), false)
        .expect("identity_create");
    let export = |api: Arc<NodeApi>| async move {
        tokio::task::spawn_blocking(move || api.public_card_export("alice".into(), LABEL.into()))
            .await
            .expect("join")
            .expect("export")
    };
    let first = secret_of(&export(api.clone()).await);

    // A node that never drains its queue.
    let (commands_tx, mut commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
    *api.state.lock().await = Some(RunState {
        cancel: CancellationToken::new(),
        join: tokio::spawn(std::future::pending::<Result<(), std::convert::Infallible>>()),
        commands_tx,
        local: None,
    });

    let revoker = api.clone();
    let revoked = tokio::task::spawn_blocking(move || revoker.public_card_revoke("alice".into()))
        .await
        .expect("join")
        .expect("revoke");
    assert!(revoked);
    let next = secret_of(&export(api.clone()).await);
    assert_ne!(first, next, "the revoked secret was handed out again");

    let mut queued = Vec::new();
    while let Ok(cmd) = commands_rx.try_recv() {
        queued.push(match cmd {
            CoreCommand::RevokeCardSecret { secret } => ("revoke", *secret.expose()),
            CoreCommand::SetPublicCardSecret { secret } => ("set", *secret.expose()),
            other => panic!("unexpected command {other:?}"),
        });
    }
    assert_eq!(queued, vec![("revoke", first), ("set", next)]);
    std::fs::remove_dir_all(&dir).ok();
}

/// A revocation the node's queue had no room for is an error, and the next
/// call revokes: the secret remembered as revoked does not make it a no-op.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_that_did_not_fit_the_queue_is_done_by_the_next() {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-public-card-full-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("config dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
        .expect("NodeApi::new");
    api.identity_create("alice".into(), false)
        .expect("identity_create");
    let exporter = api.clone();
    let card = tokio::task::spawn_blocking(move || {
        exporter.public_card_export("alice".into(), LABEL.into())
    })
    .await
    .expect("join")
    .expect("export");
    let first = secret_of(&card);

    // A node whose queue is full and never drained.
    let (commands_tx, mut commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
    for _ in 0..COMMANDS_BUFFER {
        commands_tx
            .try_send(CoreCommand::SyncPropagation)
            .expect("prefill");
    }
    *api.state.lock().await = Some(RunState {
        cancel: CancellationToken::new(),
        join: tokio::spawn(std::future::pending::<Result<(), std::convert::Infallible>>()),
        commands_tx,
        local: None,
    });
    let revoke = |api: Arc<NodeApi>| async move {
        tokio::task::spawn_blocking(move || api.public_card_revoke("alice".into()))
            .await
            .expect("join")
    };
    assert!(
        revoke(api.clone()).await.is_err(),
        "control: the queue is full"
    );

    while commands_rx.try_recv().is_ok() {}
    assert!(revoke(api.clone()).await.expect("room now"));
    match commands_rx.try_recv() {
        Ok(CoreCommand::RevokeCardSecret { secret }) => assert_eq!(*secret.expose(), first),
        other => panic!("no revocation queued: {other:?}"),
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-807 (pins today's behaviour, not a decision): every
/// `intro_card_export` — the "Link" button, one tap — mints a one-shot card
/// and adds its secret to the store; nothing in the FFI revokes one. They
/// pile up to `CARD_SECRETS_MAX`, where each new one retires the oldest,
/// and revoking the public card leaves them all answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_time_cards_pile_up_to_the_cap_and_outlive_a_public_revoke() {
    use min_store::rendezvous::CARD_SECRETS_MAX;
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-one-time-cards-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("config dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
        .expect("NodeApi::new");
    api.identity_create("alice".into(), false)
        .expect("identity_create");
    let worker = api.clone();
    let (minted, held_after, after_revoke) = tokio::task::spawn_blocking(move || {
        let held = || {
            worker
                .open_store("alice")
                .expect("store")
                .card_secrets_all()
                .expect("cards")
                .into_iter()
                .map(|s| *s)
                .collect::<Vec<[u8; 32]>>()
        };
        let mut minted = Vec::new();
        for n in 0..=CARD_SECRETS_MAX {
            let card = worker
                .intro_card_export("alice".into(), LABEL.into())
                .expect("export");
            minted.push(secret_of(&card));
            if n == 0 {
                assert_eq!(held(), vec![minted[0]], "control: one tap, one card");
            }
        }
        let held_after = held();
        worker
            .public_card_export("alice".into(), LABEL.into())
            .expect("public export");
        assert!(worker.public_card_revoke("alice".into()).expect("revoke"));
        (minted, held_after, held())
    })
    .await
    .expect("join");

    let distinct: std::collections::HashSet<_> = minted.iter().collect();
    assert_eq!(
        distinct.len(),
        CARD_SECRETS_MAX + 1,
        "every tap a new secret"
    );
    assert_eq!(held_after.len(), CARD_SECRETS_MAX, "the cap holds");
    assert!(!held_after.contains(&minted[0]), "the oldest was retired");
    assert_eq!(held_after, minted[1..], "the newest are held, in order");
    assert_eq!(after_revoke, held_after, "the public revoke left them all");
    std::fs::remove_dir_all(&dir).ok();
}
