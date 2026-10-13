// SPDX-License-Identifier: Apache-2.0
use super::*;

fn label(chosen: &str, others: &[&str]) -> InterfaceLabel {
    InterfaceLabel {
        chosen: chosen.to_string(),
        others: others.iter().map(|s| s.to_string()).collect(),
    }
}

/// `SINGLE-IFACE-CHOICE-NOT-REVISITED`. Checking that "the text became correct" is
/// pointless — it is a string, it is always correct. A PAIR is checked:
/// with `eth0` chosen the word Wi-Fi must not be there, and with a single
/// candidate there must be no promise of a list that does not exist.
///
/// The second half turns green by itself if one forgets the branch "one candidate":
/// the phrase honestly names the interface and breaks off at the colon.
#[test]
fn the_carrier_diagnosis_names_the_chosen_interface_and_never_promises_an_empty_list() {
    let alone = label("eth0", &[]);
    let msg = alone.carrier_never_heard();

    assert!(
        msg.contains("eth0"),
        "the chosen interface must be named: {msg}"
    );
    assert!(
        !msg.to_lowercase().contains("wi-fi"),
        "eth0 was chosen, but the phrase talks about Wi-Fi: {msg}"
    );
    assert!(
        !msg.contains("nearby"),
        "there are no other candidates — nothing to promise about them: {msg}"
    );
    assert!(
        !msg.trim_end().ends_with(':') && !msg.contains(": ."),
        "the phrase broke off into an enumeration that does not exist: {msg}"
    );
    // A single candidate is the only case where the cause can be asserted: there is simply no
    // other interface to blame it on.
    assert!(
        msg.contains("firewall"),
        "without other candidates the hardware/firewall hypothesis is apt: {msg}"
    );
}

/// The second half of the same pair: there are other candidates — they must be
/// visible, and the affirmative firewall diagnosis must soften. Otherwise the person goes
/// hunting for a firewall where a working NIC stands right beside it.
#[test]
fn the_carrier_diagnosis_names_the_interfaces_we_are_not_listening_on() {
    let msg = label("eth0", &["wlan0", "enp3s0"]).carrier_never_heard();

    assert!(msg.contains("eth0"), "{msg}");
    assert!(msg.contains("wlan0") && msg.contains("enp3s0"), "{msg}");
    assert!(
        !msg.contains("likely the network hardware"),
        "with a working neighbour nearby the cause cannot be asserted: {msg}"
    );
    assert!(
        msg.contains("not re-evaluated"),
        "the person needs to know that a restart is mandatory: {msg}"
    );
}

/// `Lost` and `Vanished` carry the same tail, and the same "no others" branch.
/// Separating them would be easy (three phrases), but the branch can be forgotten in any one.
#[test]
fn every_phrase_that_can_list_others_also_survives_having_none() {
    let alone = label("wlan0", &[]);
    let crowded = label("wlan0", &["eth0"]);

    for (empty, full, what) in [
        (alone.carrier_lost(), crowded.carrier_lost(), "carrier_lost"),
        (
            alone.address_vanished(),
            crowded.address_vanished(),
            "address_vanished",
        ),
    ] {
        assert!(empty.contains("wlan0"), "{what}: {empty}");
        assert!(
            !empty.contains("nearby"),
            "{what}: a list promised for an empty list: {empty}"
        );
        assert!(full.contains("eth0"), "{what}: {full}");
        assert!(
            full.contains("nearby"),
            "{what}: others exist but are not named: {full}"
        );
    }

    assert!(
        alone.address_vanished().contains("until restart"),
        "«announcing the last known one» without this reads as a temporary measure"
    );
}

/// Suitability is asked by TWO — the selection and the phrase — and they must ask
/// the same thing. If they diverge, "a suitable one is nearby" will start naming what
/// `select_all_auto_interfaces` would never have taken.
#[test]
fn what_counts_as_suitable_is_one_rule_for_the_choice_and_for_the_message() {
    let candidates = vec![
        IfaceCandidate {
            name: "wlan0".into(),
            addr: addr("fe80::1"),
            index: 1,
            is_p2p: false,
            is_loopback: false,
            is_down: false,
        },
        IfaceCandidate {
            name: "amn0".into(),
            addr: addr("fe80::2"),
            index: 2,
            is_p2p: true,
            is_loopback: false,
            is_down: false,
        },
        IfaceCandidate {
            name: "tun9".into(),
            addr: addr("fe80::3"),
            index: 3,
            is_p2p: false,
            is_loopback: false,
            is_down: false,
        },
    ];

    assert_eq!(adopted(&candidates), vec!["wlan0"]);
    let chosen = "wlan0";

    // The list is taken FROM THE LABEL and not recomputed by the test: computing it itself
    // would make the guard watch `is_suitable` against `select_all_auto_interfaces` and would
    // sleep through a divergence exactly where it lives, in `from_candidates`.
    let label = InterfaceLabel::from_candidates(chosen, &candidates);
    assert!(
        label.others.is_empty(),
        "p2p tunnel and tun are not suitable either for choosing or for the phrase: {:?}",
        label.others
    );

    // Control arm: a suitable neighbour MUST get into the label, otherwise the check above
    // would turn green on "the label is always empty".
    let mut with_peer = candidates.clone();
    with_peer.push(IfaceCandidate {
        name: "eth0".into(),
        addr: addr("fe80::4"),
        index: 4,
        is_p2p: false,
        is_loopback: false,
        is_down: false,
    });
    let label = InterfaceLabel::from_candidates(chosen, &with_peer);
    assert_eq!(label.others, vec!["eth0".to_string()]);
}

/// `lo` (Linux) / `lo0` (macOS) usually have no fe80::* — it is loopback. The test
/// checks that we correctly return NotFound, and do not panic.
#[test]
fn no_link_local_on_loopback_or_missing_iface() {
    // `lo`/`lo0`: only `::1`/`127.0.0.1`, no fe80::*.
    let err = find_link_local("lo").or_else(|_| find_link_local("lo0"));
    assert!(err.is_err());

    // Nonexistent iface.
    let err = find_link_local("definitely_not_real_iface_zzz9").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

fn addr(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// Names [`select_all_auto_interfaces`] adopts, in its order. The tests of
/// the former single choice (`select_auto_interface`, removed by
/// `IFACE-AUTO-MULTI-REMAINDER` (5)) assert this whole list: its head is
/// what that choice returned, and its tail is what the live code adopts.
fn adopted(candidates: &[IfaceCandidate]) -> Vec<&str> {
    select_all_auto_interfaces(candidates)
        .into_iter()
        .map(|c| c.name.as_str())
        .collect()
}

fn cand(name: &str) -> IfaceCandidate {
    IfaceCandidate {
        name: name.into(),
        addr: addr("fe80::1"),
        index: 1,
        is_p2p: false,
        is_loopback: false,
        is_down: false,
    }
}

/// Scene captured on the development machine: `wlan0` (Wi-Fi) + `amn0` (VPN,
/// `POINTOPOINT`, MTU 1376) + `lo`. It is precisely this that showed a name filter alone is not
/// enough: `amn0` is in none of the reference lists.
#[test]
fn point_to_point_tunnel_is_never_chosen() {
    let mut lo = cand("lo");
    lo.is_loopback = true;
    let mut vpn = cand("amn0");
    vpn.is_p2p = true;
    let wifi = cand("wlan0");

    let all = vec![lo.clone(), vpn.clone(), wifi.clone()];
    assert_eq!(adopted(&all), vec!["wlan0"]);

    // Control arm: without Wi-Fi there is NOTHING to choose — a tunnel is no substitute.
    // If `is_p2p` were not filtered out, `amn0` would be chosen here, and the node would
    // send multicast into the VPN.
    let no_wifi = vec![lo, vpn];
    assert!(adopted(&no_wifi).is_empty());
}

/// Order of preference and, above all, DETERMINISM: the choice must not
/// depend on the order in which `getifaddrs(3)` returns entries.
#[test]
fn choice_is_deterministic_and_prefers_wifi_then_wired() {
    let forward = vec![cand("docker0"), cand("eth0"), cand("wlan0")];
    let backward = vec![cand("wlan0"), cand("eth0"), cand("docker0")];
    for order in [&forward, &backward] {
        assert_eq!(adopted(order), vec!["wlan0", "eth0", "docker0"]);
    }

    let wired_only = vec![cand("docker0"), cand("br-1a2b"), cand("eth0")];
    assert_eq!(adopted(&wired_only), vec!["eth0", "br-1a2b", "docker0"]);

    // A bridge comes last but is adopted: it is a real L2 segment, not a
    // tunnel, and there is no reason to refuse it.
    let bridges = vec![cand("docker0"), cand("br-1a2b")];
    assert_eq!(adopted(&bridges), vec!["br-1a2b", "docker0"]);
}

/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: `select_all_auto_interfaces` takes
/// EVERY suitable one, not a single best — and in the same deterministic
/// order as the single choice (rank, then name).
#[test]
fn select_all_takes_every_suitable_interface_in_deterministic_order() {
    let mut lo = cand("lo");
    lo.is_loopback = true;
    let mut vpn = cand("amn0");
    vpn.is_p2p = true;
    let backward = vec![cand("eth0"), lo.clone(), cand("wlan0"), vpn.clone()];

    let chosen: Vec<&str> = select_all_auto_interfaces(&backward)
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(
        chosen,
        vec!["wlan0", "eth0"],
        "both suitable ones were taken; the order is rank, then name, not input order"
    );

    // Control arm: unsuitable ones (`lo`, a p2p tunnel) do not get in under
    // any input order.
    let forward = vec![vpn, cand("wlan0"), lo, cand("eth0")];
    let chosen_forward: Vec<&str> = select_all_auto_interfaces(&forward)
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(chosen_forward, vec!["wlan0", "eth0"]);
}

/// An empty candidate list gives an empty result: not a panic and not the first one
/// that comes along. `select_all_auto_interfaces` has no favourite to fall back on like
/// `min_by`; it simply has nothing to filter.
#[test]
fn select_all_is_empty_when_nothing_is_suitable() {
    let mut lo = cand("lo");
    lo.is_loopback = true;
    assert!(select_all_auto_interfaces(&[lo]).is_empty());
    assert!(select_all_auto_interfaces(&[]).is_empty());
}

/// The list of skipped names is by prefixes, not by name: the reference enumerates
/// `rmnet0`..`rmnet7`, and its filter does not catch `rmnet_data0`.
#[test]
fn android_system_interfaces_are_skipped_by_prefix() {
    let mobile = vec![cand("rmnet_data0"), cand("dummy0"), cand("tun0")];
    assert!(adopted(&mobile).is_empty());

    let with_wifi = vec![cand("rmnet_data0"), cand("wlan0")];
    assert_eq!(adopted(&with_wifi), vec!["wlan0"]);
}

/// An interface that is down is not a candidate, even if the name is suitable.
#[test]
fn interface_that_is_down_is_not_chosen() {
    let mut down = cand("wlan0");
    down.is_down = true;
    assert_eq!(adopted(&[down, cand("eth0")]), vec!["eth0"]);
}

fn found(s: &str) -> io::Result<(Ipv6Addr, u32)> {
    Ok((addr(s), 2))
}

fn found_at(s: &str, index: u32) -> io::Result<(Ipv6Addr, u32)> {
    Ok((addr(s), index))
}

fn absent() -> io::Result<(Ipv6Addr, u32)> {
    Err(io::Error::new(io::ErrorKind::NotFound, "no link-local"))
}

/// The outcome for which item 3 exists: the address changed under us.
/// It is exactly this that used to silently kill discovery — neighbours compute the expected
/// peering hash from the address of the DATAGRAM, while we announced the hash of the old one.
#[test]
fn a_new_address_is_reported_once_with_both_ends_named() {
    let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));

    assert_eq!(
        watcher.observe(&found("fe80::2")),
        Some(AddressEvent::Changed {
            from: addr("fe80::1"),
            to: addr("fe80::2"),
        })
    );
    assert_eq!(watcher.current(), Some(addr("fe80::2")));
    // A second probe of the same address — no longer news.
    assert_eq!(watcher.observe(&found("fe80::2")), None);
}

/// Control arm. Without it, an observer that always stays silent, and an observer
/// that shouts "changed" on every probe, give the same
/// green result.
#[test]
fn an_unchanged_address_never_reports_anything() {
    let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));
    for _ in 0..15 {
        assert_eq!(watcher.observe(&found("fe80::1")), None);
    }
    assert_eq!(watcher.current(), Some(addr("fe80::1")));
}

#[test]
fn a_missing_address_is_reported_once_and_then_its_return() {
    let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));

    assert_eq!(watcher.observe(&absent()), Some(AddressEvent::Vanished));
    assert_eq!(watcher.current(), None, "no address now");
    // Event on transition — the second empty probe stays silent.
    assert_eq!(watcher.observe(&absent()), None);

    assert_eq!(
        watcher.observe(&found("fe80::9")),
        Some(AddressEvent::Restored {
            to: addr("fe80::9")
        }),
        "a return is Restored, not Changed: nothing to blame on a change"
    );
    assert_eq!(watcher.current(), Some(addr("fe80::9")));
}

/// A failure of `getifaddrs(3)` itself is the absence of a fact, not a fact about the
/// absence of an address. Lumping it into `Vanished` would mean emitting a pair of
/// false events on every sneeze of the syscall.
#[test]
fn a_broken_syscall_is_not_a_missing_address() {
    let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));
    let broken: io::Result<(Ipv6Addr, u32)> = Err(io::Error::other("getifaddrs exploded"));

    assert_eq!(watcher.observe(&broken), None);
    assert_eq!(watcher.current(), Some(addr("fe80::1")));
}

/// A real task on a nonexistent interface: the probe is always `NotFound`,
/// so NOTHING may go into `watch`: we still have nothing to announce, except the
/// last known address.
#[tokio::test]
async fn refresh_task_keeps_the_last_known_address_when_probes_find_nothing() {
    let initial = addr("fe80::1");
    let (rx, _index_rx, task) = spawn_address_refresh(
        "definitely_not_real_iface_zzz9".to_string(),
        initial,
        7,
        Duration::from_millis(20),
        Arc::new(InterfaceLabel::default()),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        *rx.borrow(),
        initial,
        "an empty probe has no right to overwrite the address"
    );
    drop(rx);
    task.abort();
}

/// `IFACE-AUTO-CARRY-FOUR` item 2, the outcome for which it exists: the interface was
/// re-created, the address is THE SAME (EUI-64 from the same MAC), the index is new.
/// A pair is checked: the index detector reports, while the address watcher on the same
/// probe must stay silent, otherwise the phrase in the log would be about an address change
/// that never happened.
/// that never happened.
#[test]
fn a_new_ifindex_under_the_same_address_is_reported_and_is_not_an_address_change() {
    let probe = found_at("fe80::1", 7);
    assert_eq!(ifindex_change(3, &probe), Some(7));

    let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));
    assert_eq!(
        watcher.observe(&probe),
        None,
        "the address did not change — nothing to blame on an address change"
    );
}

/// Control arm. Without it, a detector that reports on EVERY probe and a correct one
/// give the same green result: the arm above turns green for both.
#[test]
fn an_unchanged_ifindex_never_reports_anything() {
    for _ in 0..15 {
        assert_eq!(ifindex_change(3, &found_at("fe80::1", 3)), None);
        assert_eq!(ifindex_change(3, &found_at("fe80::2", 3)), None);
    }
}

/// A failed probe is the absence of a fact, not an index change. Lumping it into `Some`
/// would mean declaring the interface re-created on every sneeze of `getifaddrs(3)`,
/// and substituting into the phrase an index that the probe did not bring.
#[test]
fn a_failed_probe_is_not_an_ifindex_change() {
    assert_eq!(ifindex_change(3, &absent()), None);
    let broken: io::Result<(Ipv6Addr, u32)> = Err(io::Error::other("getifaddrs exploded"));
    assert_eq!(ifindex_change(3, &broken), None);
}

/// The zero arm. It guards OUR refusal, not the return of the syscall: the kernel
/// `join_multicast_v6(.., 0)` accepts it and chooses the interface itself —
/// measured. So without this refusal the scene on a single-NIC machine would pass
/// green, and the node would silently move onto an interface that nobody chose.
#[test]
fn ifindex_zero_is_not_an_index_and_is_refused_by_us() {
    assert_eq!(
        ifindex_change(3, &found_at("fe80::1", 0)),
        None,
        "zero means «unknown», not «changed to zero»"
    );
    // And it must not read as a change even when the known index is itself 0.
    assert_eq!(ifindex_change(0, &found_at("fe80::1", 0)), None);
    // Control: a real index in the same place still passes.
    assert_eq!(ifindex_change(0, &found_at("fe80::1", 7)), Some(7));
}

/// The phrase is checked as a PAIR, like all the others here. First: it must
/// differ from `address_vanished` — otherwise the separation of causes exists
/// only in the code, while the person sees one and the same thing in the log. Second: it must
/// FOLLOW THE NUMBERS — binding by name would guard the mechanism, not the value, and a phrase
/// with hard-coded indices would pass both halves.
#[test]
fn the_ifindex_diagnosis_differs_from_a_vanished_address_and_follows_the_numbers() {
    let alone = label("wlan0", &[]);
    let msg = alone.ifindex_changed(3, 7);

    assert!(msg.contains("wlan0"), "{msg}");
    assert!(
        msg.contains('3') && msg.contains('7'),
        "both indices: {msg}"
    );
    assert_ne!(
        msg,
        alone.address_vanished(),
        "two different faults must come with different phrases"
    );
    assert!(
        !msg.contains("no link-local"),
        "the address is in place — the phrase about a vanished address is false here: {msg}"
    );
    assert!(
        msg.contains("until restart"),
        "sockets are not re-created, the person needs to know the cost: {msg}"
    );
    assert_ne!(
        alone.ifindex_changed(3, 7),
        alone.ifindex_changed(3, 8),
        "the phrase must carry NUMBERS, not the fact of the event"
    );
    assert_ne!(alone.ifindex_changed(3, 7), alone.ifindex_changed(4, 7));

    // The same branch "no others / others present" as in all phrases with a tail.
    assert!(
        !msg.contains("nearby"),
        "a list promised for an empty list: {msg}"
    );
    let crowded = label("wlan0", &["eth0"]).ifindex_changed(3, 7);
    assert!(
        crowded.contains("eth0") && crowded.contains("nearby"),
        "{crowded}"
    );
}
