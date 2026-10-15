// SPDX-License-Identifier: Apache-2.0
//! TASK-361 AC#2: the bug-report journal carries nothing personal.
//!
//! Scene: two FFI nodes over loopback TCP; bob sends alice a text. Beside the
//! journal, a raw `fmt` layer at the same level records the same events, and
//! it is the live control: every item searched for in the journal must first
//! be found in the raw log, or the search proves nothing.
//!
//! The items: both addresses, every hex identifier of 16+ chars the raw log
//! holds, and the shapes a careless log line would leak in (an IP and a MAC
//! in an error, a name quoted in one, a message text as a field value and
//! interpolated into a message). The node itself logs no text or names; the
//! synthetic lines stand for the next line that would.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use min_ffi::{diag_export, diag_layer, diag_start, diag_stop, NodeApi, NodeEvent};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::Layer;

const WAIT: Duration = Duration::from_secs(60);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "min-ffi-diag-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// The raw log: what a plain `fmt` layer writes, kept in memory.
#[derive(Clone, Default)]
struct Raw(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Raw {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Hex runs of 16+ chars: identifiers, whatever field carried them.
fn hex_identifiers(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .filter(|w| w.len() >= 16)
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Waits for an event matching `want`, up to [`WAIT`].
async fn wait_for(api: &NodeApi, want: impl Fn(&NodeEvent) -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < WAIT {
        let left = WAIT.saturating_sub(started.elapsed());
        match tokio::time::timeout(left, api.recv_event()).await {
            Ok(Ok(Some(ev))) if want(&ev) => return true,
            Ok(Ok(Some(_))) => continue,
            _ => return false,
        }
    }
    false
}

#[test]
fn the_journal_of_a_real_exchange_holds_nothing_personal() {
    let raw = Raw::default();
    let sink = raw.clone();
    let raw_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .with_filter(LevelFilter::INFO);
    tracing::subscriber::set_global_default(
        tracing_subscriber::registry()
            .with(raw_layer)
            .with(diag_layer()),
    )
    .unwrap();

    let logs = ScratchDir::new("logs");
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    diag_start(logs.path(), rand::random::<[u8; 32]>().to_vec(), epoch).unwrap();

    let dir_a = ScratchDir::new("alice");
    let dir_b = ScratchDir::new("bob");
    for d in [&dir_a, &dir_b] {
        std::fs::write(
            d.0.join("config.toml"),
            "[announce]\nself_interval_secs = 1\n",
        )
        .unwrap();
    }
    let alice = NodeApi::new(dir_a.path(), None).unwrap();
    let bob = NodeApi::new(dir_b.path(), None).unwrap();
    alice
        .identity_create("Liddell".into(), false, false)
        .unwrap();
    bob.identity_create("Tolkien".into(), false, false).unwrap();
    let alice_dest = alice
        .identity_load("Liddell".into())
        .unwrap()
        .destination_hash_hex;
    let bob_dest = bob
        .identity_load("Tolkien".into())
        .unwrap()
        .destination_hash_hex;
    let text = format!("встретимся у фонтана {}", rand::random::<u32>());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let delivered = rt.block_on(async {
        let addr = alice
            .start_listen("Liddell".into(), "127.0.0.1:0".into(), "delivery".into())
            .await
            .expect("alice listens");
        bob.start_client("Tolkien".into(), addr, "delivery".into())
            .await
            .expect("bob connects");
        let heard = wait_for(&bob, |ev| {
            matches!(ev, NodeEvent::AnnounceReceived { destination_hash_hex, .. }
                if *destination_hash_hex == alice_dest)
        })
        .await;
        assert!(heard, "bob did not hear alice — scene not assembled");
        bob.send_lxmf(
            None,
            alice_dest.clone(),
            String::new(),
            text.clone(),
            None,
            None,
            None,
            Vec::new(),
        )
        .await
        .expect("bob sends");
        let delivered = wait_for(
            &alice,
            |ev| matches!(ev, NodeEvent::LxmfReceived { content, .. } if *content == text),
        )
        .await;
        bob.stop().await.ok();
        alice.stop().await.ok();
        delivered
    });
    assert!(
        delivered,
        "alice did not receive the text — scene not assembled"
    );

    // The shapes the next careless log line would leak in.
    let ip = "192.168.77.13";
    let mac = "3c:5a:b4:01:02:0f";
    let name = "Алиса Лидделл";
    tracing::warn!(target: "min_test", error = %format!("connect {ip}:4242 refused"), "tcp connect failed");
    tracing::warn!(target: "min_test", error = %format!("ble {mac} lost"), "ble link lost");
    tracing::warn!(target: "min_test", error = %format!("bad profile {name:?}"), "profile rejected");
    tracing::warn!(target: "min_test", error = %format!("no path to {bob_dest}"), "send failed");
    tracing::info!(target: "min_test", content = %text, "message stored");
    tracing::info!(target: "min_test", "delivered {}", text);

    let journal = diag_export(logs.path()).unwrap();
    diag_stop();
    let raw = String::from_utf8(raw.0.lock().unwrap().clone()).unwrap();

    let mut items: BTreeSet<String> = hex_identifiers(&raw);
    let identifiers = items.len();
    for item in [&alice_dest, &bob_dest, ip, mac, name, &text] {
        items.insert(item.to_string());
    }
    let mut missing_in_raw = Vec::new();
    let mut leaked = Vec::new();
    for item in &items {
        if !raw.to_lowercase().contains(&item.to_lowercase()) {
            missing_in_raw.push(item.clone());
        }
        if journal.to_lowercase().contains(&item.to_lowercase()) {
            leaked.push(item.clone());
        }
    }
    assert!(
        missing_in_raw.is_empty(),
        "control: the raw log must hold every item searched for, missing {missing_in_raw:?}"
    );
    assert!(
        identifiers >= 2,
        "control: raw log holds {identifiers} hex identifiers"
    );
    assert!(leaked.is_empty(), "journal leaks {leaked:?}");

    // Proof of execution: the journal took the scene and the synthetic lines.
    let lines = journal.lines().count();
    for literal in [
        "tcp connect failed",
        "ble link lost",
        "profile rejected",
        "message stored",
    ] {
        assert!(
            journal.contains(literal),
            "journal lacks {literal:?} ({lines} lines)"
        );
    }
    assert!(journal.contains("<ip4>:4242") && journal.contains("<mac>") && journal.contains("<q>"));
    assert!(
        journal.contains("min_node"),
        "the node's own lines reached the journal"
    );
    assert!(journal.contains(" @"), "identifiers became pseudonyms");
}
