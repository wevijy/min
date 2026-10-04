// SPDX-License-Identifier: Apache-2.0
//! TASK-170 step 4г (`plans/pq-pair-envelope.md` §7.3, "a fresh epoch goes to
//! disk on unlock"): a node booted on a locked store cannot read its prekey
//! sidecar, so it issues a fresh epoch in memory and serves part B from it.
//! The unlock owes that epoch to the sidecar — laid over the slots already
//! there, which envelopes in flight were sealed to — and must not wait for the
//! hourly rotation tick to do it.
//!
//! One full `node_loop` on one side of a mock BLE pair; nothing else is on the
//! air. Read from a second handle on the same database, the way the next boot
//! reads it.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_ratchet::prekey_rotation::OfflinePrekeyStore;
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

const DEK: [u8; 32] = [0x4D; 32];

/// `OfflinePrekeyStore::to_bytes`: version, OPK count, slot count (u16).
const SIDECAR_HEADER_LEN: usize = 4;

/// Well inside the hourly rotation tick, whose first firing the loop consumes
/// at start: a sidecar that changes in this window was written by the unlock.
const SETTLE_WINDOW: Duration = Duration::from_secs(15);

fn silent_config() -> Config {
    let mut c = Config::default();
    c.announce.rate_cap_percent = 0.0;
    c
}

fn sidecar_on_disk(db: &std::path::Path) -> Option<OfflinePrekeyStore> {
    let store = Store::open(db, Some(DEK)).ok()?;
    let bytes = store.own_prekeys_load().ok()??;
    OfflinePrekeyStore::from_bytes(&bytes).ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_epoch_issued_on_a_locked_boot_reaches_the_sidecar_on_unlock() {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let db = tmp_db("locked");
    let now_secs = u64::try_from(min_store::now_ms() / 1000).unwrap();

    let on_disk = OfflinePrekeyStore::new(now_secs.saturating_sub(60));
    Store::open(&db, Some(DEK))
        .unwrap()
        .own_prekeys_save(&on_disk.to_bytes())
        .unwrap();
    let mut store = Store::open(&db, Some(DEK)).unwrap();
    store.lock();

    let pair = mock_ble_pair();
    let _idle_peer = pair.b;
    let cancel = CancellationToken::new();
    let (ev_tx, _ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "me".to_string(),
        me,
        my_lxmf_dest: my_lxmf,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config: silent_config(),
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let transport = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    cmd_tx
        .send(NodeCommand::DekUnlock { dek: DEK.into() })
        .await
        .unwrap();

    let mut polls = 0u32;
    let settled = tokio::time::timeout(SETTLE_WINDOW, async {
        loop {
            polls += 1;
            if let Some(disk) = sidecar_on_disk(&db).filter(|d| d.live_epoch_count() == 2) {
                break disk;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join).await;

    let disk = settled.unwrap_or_else(|_| {
        panic!(
            "the sidecar still holds {:?} after {polls} reads in {SETTLE_WINDOW:?}: \
             the epoch issued while locked did not reach it on unlock",
            sidecar_on_disk(&db).map(|d| d.live_epochs())
        )
    });
    assert_eq!(disk.live_epochs(), vec![1, 2], "laid over, renumbered");
    assert_ne!(
        disk.current(),
        on_disk.current(),
        "the epoch issued while locked is current"
    );
    // The record format puts a fixed header before the slots: the slot that
    // was on disk must come back byte for byte, its seed included.
    let first_slot = &on_disk.to_bytes()[SIDECAR_HEADER_LEN..];
    assert_eq!(
        &disk.to_bytes()[SIDECAR_HEADER_LEN..SIDECAR_HEADER_LEN + first_slot.len()],
        first_slot,
        "the slot that was on disk still opens"
    );
}
