// SPDX-License-Identifier: Apache-2.0
//! [`format_event`]: the field rules, on events made by the real macros.

use std::sync::{Arc, Mutex};

use tracing::subscriber::with_default;
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

use super::line::{format_event, format_note, literal_message, LINE_MAX};

fn tag(value: &str) -> String {
    format!("@<{value}>")
}

/// Collects the journal lines of the events logged inside it.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl<S: Subscriber> Layer<S> for Lines {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        self.0.lock().unwrap().push(format_event(event, 42, &tag));
    }
}

fn lines_of(log: impl FnOnce()) -> Vec<String> {
    let lines = Lines::default();
    with_default(tracing_subscriber::registry().with(lines.clone()), log);
    let out = lines.0.lock().unwrap().clone();
    out
}

fn one_line(log: impl FnOnce()) -> String {
    let lines = lines_of(log);
    assert_eq!(lines.len(), 1, "one event logged: {lines:?}");
    lines[0].trim_end().to_string()
}

#[test]
fn a_literal_is_one_piece_and_an_interpolation_is_not() {
    let name = "Alice";
    assert_eq!(
        literal_message(&format_args!("link opened")),
        Some("link opened".into())
    );
    assert_eq!(literal_message(&format_args!("hello {name}")), None);
    assert_eq!(literal_message(&format_args!("{name} said hi")), None);
    let (a, b) = (1, 2);
    assert_eq!(literal_message(&format_args!("{a} {b}")), None);
    // rustc folds literal arguments into the template: still a literal.
    assert_eq!(
        literal_message(&format_args!("{} {}", 1, 2)),
        Some("1 2".into())
    );
}

#[test]
fn the_line_names_offset_level_and_target() {
    let line = one_line(|| tracing::warn!(target: "min_node::link", "link stalled"));
    assert_eq!(line, "42 W min_node::link: link stalled");
}

#[test]
fn an_interpolated_message_is_dropped() {
    let text = "встретимся у Казанского";
    let line = one_line(|| tracing::info!("got {}", text));
    assert!(line.ends_with(": <fmt>"), "{line}");
}

#[test]
fn numbers_pass_and_identifiers_become_pseudonyms_under_any_name() {
    let id = "00112233445566778899aabbccddeeff";
    let line = one_line(
        || tracing::info!(len = 1601u64, hops = -1i64, ok = true, link_id = %id, anything = %id, "sent"),
    );
    assert!(line.contains(" len=1601 hops=-1 ok=true"), "{line}");
    assert!(
        line.contains(&format!(" link_id=@<{id}> anything=@<{id}>")),
        "{line}"
    );
}

#[test]
fn a_text_field_is_scrubbed_and_any_other_string_dropped() {
    let line = one_line(|| {
        tracing::warn!(
            error = %"connect 10.0.0.7:4242 refused",
            name = %"Alice",
            content = ?"привет",
            count = %"17",
            "send failed"
        )
    });
    assert!(line.contains(" error=connect <ip4>:4242 refused"), "{line}");
    assert!(line.contains(" name=<str>"), "{line}");
    assert!(line.contains(" content=<str>"), "{line}");
    assert!(line.contains(" count=17"), "{line}");
    assert!(
        !line.contains("Alice") && !line.contains("привет"),
        "{line}"
    );
}

/// TASK-464 bug 4: `info!(?addr, "peer connected")` (`min-node` `node.rs`)
/// with a BLE peer. The derived `Debug` printed the key as decimal bytes,
/// which the scrub keeps as numbers.
#[test]
fn a_ble_peer_address_becomes_a_pseudonym() {
    let key: [u8; min_identity::ADDRESS_LEN] = core::array::from_fn(|i| (i as u8) * 7 + 3);
    let addr = min_transport::TransportAddr::Ble(key);
    let line = one_line(|| tracing::info!(?addr, "peer connected"));
    let decimal = format!("{}, {}, {}", key[0], key[1], key[2]);
    assert!(!line.contains(&decimal), "{line}");
    assert!(
        line.contains(&format!("addr=Ble(@<{}>)", hex::encode(key))),
        "{line}"
    );
}

/// The other two kinds keep their shape; the scrub replaces the IP.
#[test]
fn tcp_and_udp_peer_addresses_lose_the_ip() {
    let tcp = min_transport::TransportAddr::Tcp("10.0.0.7:4242".parse().unwrap());
    let udp = min_transport::TransportAddr::Udp {
        addr: "fe80::1c2b:3aff:fe4d:5e6f".parse().unwrap(),
        scope_id: 3,
    };
    let line = one_line(|| tracing::info!(addr = ?tcp, peer = ?udp, "peer connected"));
    assert!(line.contains("addr=Tcp(<ip4>:4242)"), "{line}");
    assert!(
        line.contains("peer=Udp { addr: <ip6>, scope_id: 3 }"),
        "{line}"
    );
    assert!(
        !line.contains("10.0.0.7") && !line.contains("fe80"),
        "{line}"
    );
}

/// TASK-464 security review: a text field takes `Debug` of anything, and a
/// derived `Debug` prints bytes as a decimal list. Every text field is tried.
#[test]
fn a_debug_byte_array_never_reaches_a_text_field() {
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Event {
        dest: [u8; 16],
    }
    let event = Event {
        dest: core::array::from_fn(|i| (i as u8) * 13 + 1),
    };
    let bytes: Vec<u8> = vec![9, 8, 7, 6, 5, 4, 3, 2];
    let line = one_line(|| {
        tracing::warn!(
            ?event,
            code = ?bytes,
            leg = ?event.dest,
            why = ?bytes,
            peer = ?event,
            addr = ?bytes,
            error = ?event,
            reason = ?bytes,
            "debug values"
        )
    });
    for (i, w) in event.dest.windows(3).enumerate().take(3) {
        let list = format!("{}, {}, {}", w[0], w[1], w[2]);
        assert!(!line.contains(&list), "window {i}: {line}");
    }
    assert!(!line.contains("9, 8, 7"), "{line}");
    assert_eq!(line.matches("<bytes>").count(), 8, "{line}");
}

/// TASK-464: labels under `event`, `code`, `leg`, `why` are kept; the
/// counterfactual arm is the same label under a value name, still dropped.
#[test]
fn label_fields_pass_and_a_value_field_does_not() {
    let line = one_line(|| {
        tracing::warn!(
            event = "LxmfReceived",
            code = format!("0x{:02X}", 0x0Au8),
            leg = "file-pull",
            why = "link queues full",
            name = "file-pull",
            "labels"
        )
    });
    assert!(line.contains(" event=LxmfReceived"), "{line}");
    assert!(line.contains(" code=0x0A"), "{line}");
    assert!(line.contains(" leg=file-pull"), "{line}");
    assert!(line.contains(" why=link queues full"), "{line}");
    assert!(line.contains(" name=<str>"), "{line}");
}

/// TASK-464: the supervised TCP client's own line, from the real site — a
/// server that refuses — reaches the journal with the port and no IP.
#[test]
fn a_refused_tcp_connect_is_logged_without_the_ip() {
    // Below the ephemeral range, so no one else's `bind(0)` makes it answer
    // (TASK-725).
    let port = crate::test_port::free_port();
    let lines = lines_of(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let client = min_transport::connect_supervised(&format!("127.0.0.1:{port}"), None)
                .await
                .unwrap();
            // The first attempt is made at once; the pause after it is 500 ms.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            drop(client);
        });
    });
    let failed: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("TCP client connect failed"))
        .collect();
    assert_eq!(failed.len(), 1, "{lines:?}");
    let line = failed[0];
    assert!(line.contains(" I "), "{line}");
    assert!(line.contains(&format!(" addr=<ip4>:{port} ")), "{line}");
    assert!(line.contains(" run=1"), "{line}");
    assert!(!line.contains("127.0.0.1"), "{line}");
}

/// TASK-464: the node's new info lines, in the field shapes of their sites
/// (`recv_announce.rs`, `ticks.rs`, `file_pull.rs`, `file_put.rs`,
/// `resource_session/sessions.rs`): ids become pseudonyms, counts pass.
#[test]
fn the_new_node_lines_carry_only_counts_and_pseudonyms() {
    let id = "00112233445566778899aabbccddeeff";
    let lines = lines_of(|| {
        tracing::info!(dest = %id, hops = 3u8, relayed = true, "first announce heard from this address");
        tracing::info!(receivers = 2u64, "self-announce reach changed");
        tracing::info!(
            file_id = %id, bytes = 70_000u64, segments = 2u64, elapsed_ms = 900u64,
            link_bytes = 35_000u64, from_holder = false, "TASK-333: file pulled whole"
        );
        tracing::info!(
            file_id = %id, bytes = 70_000u64, segments_sent = 2u32, elapsed_ms = 900u64,
            "TASK-336: the node holds the file"
        );
        tracing::info!(
            parts = 40u64,
            resends = 3u64,
            adv_retries = 0u32,
            proof_knocks = 1u32,
            "Resource sent with repeats"
        );
        tracing::info!(
            parts = 40u64,
            premature_after_timeout = 1u64,
            premature_after_progress = 0u64,
            "Resource received with re-asks"
        );
    });
    let expected = [
        format!("first announce heard from this address dest=@<{id}> hops=3 relayed=true"),
        "self-announce reach changed receivers=2".to_string(),
        format!("TASK-333: file pulled whole file_id=@<{id}> bytes=70000 segments=2 elapsed_ms=900 link_bytes=35000 from_holder=false"),
        format!("TASK-336: the node holds the file file_id=@<{id}> bytes=70000 segments_sent=2 elapsed_ms=900"),
        "Resource sent with repeats parts=40 resends=3 adv_retries=0 proof_knocks=1".to_string(),
        "Resource received with re-asks parts=40 premature_after_timeout=1 premature_after_progress=0".to_string(),
    ];
    assert_eq!(lines.len(), expected.len(), "{lines:?}");
    for (line, want) in lines.iter().zip(&expected) {
        assert!(line.trim_end().ends_with(want.as_str()), "{line} / {want}");
    }
}

#[test]
fn a_long_line_is_cut() {
    let long = "x".repeat(2 * LINE_MAX);
    let line = one_line(|| tracing::error!(reason = %long, "too long"));
    assert!(line.len() <= LINE_MAX, "{}", line.len());
}

/// TASK-821 K4: the stand's lines as the journal writes them. The node's
/// arrival line (`min-node` `node/app_recv.rs`, `note_arrival`) keeps the
/// link in its literal and the numbers as they are; the app's start line
/// (`StandLines.appStart`) keeps the build hash because of its `g`, where a
/// bare hash becomes a pseudonym (the live control of that rule).
#[test]
fn the_stand_lines_keep_what_the_stand_reads() {
    let line = one_line(|| tracing::info!(hops = 1u8, mail_node = false, "received link=WIFI"));
    assert!(
        line.ends_with(": received link=WIFI hops=1 mail_node=false"),
        "{line}"
    );
    assert_eq!(
        format_note(7, 'I', "app", "app 0.2.0 (20) build g6d04e3a4b", &tag).trim_end(),
        "7 I app: app 0.2.0 (20) build g6d04e3a4b"
    );
    assert_eq!(
        format_note(7, 'I', "app", "app 0.2.0 (20) build 6d04e3a4b", &tag).trim_end(),
        "7 I app: app 0.2.0 (20) build @<6d04e3a4b>"
    );
}
