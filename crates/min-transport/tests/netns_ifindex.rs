// SPDX-License-Identifier: Apache-2.0
//! `IFACE-AUTO-CARRY-2b`: a scene of a real `ifindex` change under a running node.
//!
//! The scene lives in its own network namespace: `unshare -Urn` gives root
//! INSIDE the namespace to an unprivileged process, so `ip link
//! add/del` works here without sudo. The test restarts itself inside —
//! it is a process, not a command, that can enter the namespace.
//!
//! A half of the scene that is easy to lose: the MAC is pinned as a literal. Without
//! this, a re-created `dummy0` gets a new MAC, and with it a new
//! link-local by EUI-64 — and the scene turns into "the address changed", passing
//! by the mechanism being checked.
//!
//! A missing instrument here FAILS, rather than being skipped: `#[ignore]`, a silent
//! `return` and "skipped by an environment variable" read alike as
//! coverage that does not exist. One can opt out with a filter (`--skip netns`) — then
//! the absence of the check is visible in the command, not hidden in the code.

use std::net::Ipv6Addr;
use std::process::Command;
use std::time::Duration;

use min_transport::auto_iface::iface::InterfaceLabel;
use min_transport::auto_iface::{
    compute_multicast_group, start_discovery, DiscoveryConfig, DiscoveryEvent,
    MulticastAddressType, MulticastScope, DEFAULT_GROUP_ID,
};

/// Stands in the child started inside the namespace.
const CHILD_ENV: &str = "MIN_NETNS_CHILD";

const IFNAME: &str = "dummy0";
/// Pinned MAC: a fixed MAC ⇒ a fixed link-local by EUI-64.
const MAC: &str = "02:00:00:00:00:01";
/// The same one, derived by EUI-64 — we keep it as a literal, so the scene fails if
/// the kernel suddenly derives the address differently, rather than silently drifting past the
/// mechanism.
const EXPECTED_LINK_LOCAL: &str = "fe80::ff:fe00:1";

const DISCOVERY_PORT: u16 = 29716;
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(200);

/// Put the process into the namespace by restarting the test binary inside it.
///
/// Returns `true` if the caller is the parent and must not execute the body.
fn run_scene_in_netns(test_name: &str) -> bool {
    if std::env::var(CHILD_ENV).is_ok() {
        return false; // we are already inside — execute the body
    }
    let exe = std::env::current_exe().expect("path to the test binary");
    let status = Command::new("unshare")
        .args(["-Urn"])
        .arg(&exe)
        .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .status();

    match status {
        Ok(status) => assert!(
            status.success(),
            "the scene inside netns failed — see the child output above"
        ),
        Err(e) => panic!(
            "INSTRUMENT MISSING: could not run `unshare -Urn` ({e}). The scene \
             requires user namespaces (`/proc/sys/user/max_user_namespaces > 0`). \
             Opting out is only possible with a filter — `--skip netns`, and then the mechanism \
             of ifindex change is verified by nothing."
        ),
    }
    true
}

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("INSTRUMENT MISSING: no `ip` ({e}); the scene is impossible"));
    assert!(
        out.status.success(),
        "ip {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn link_local() -> Option<Ipv6Addr> {
    ip(&["-o", "-6", "addr", "show", "dev", IFNAME, "scope", "link"])
        .split_whitespace()
        .find(|t| t.starts_with("fe80"))
        .and_then(|t| t.split('/').next())
        .and_then(|t| t.parse().ok())
}

/// Bring `dummy0` up again. Returns the fresh `ifindex`.
///
/// Waits for the link-local: it appears not instantly (DAD), and a scene started
/// before it would measure the wrong thing.
async fn recreate_dummy() -> u32 {
    let _ = Command::new("ip").args(["link", "del", IFNAME]).output();
    ip(&["link", "add", IFNAME, "address", MAC, "type", "dummy"]);
    ip(&["link", "set", IFNAME, "up"]);

    for _ in 0..100 {
        if let Some(addr) = link_local() {
            assert_eq!(
                addr.to_string(),
                EXPECTED_LINK_LOCAL,
                "link-local moved away from the pinned MAC — the scene is no longer about changing \
                 the index alone"
            );
            return min_transport::auto_iface::if_nametoindex(IFNAME).expect("ifindex");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("INSTRUMENT BROKEN: {IFNAME} never got a link-local");
}

/// Multicast group membership by the KERNEL's version, not by our code's version.
///
/// `/proc/net/igmp6` is an instrument outside the mechanism being checked, and that is the whole
/// point: one's own echo is delivered by membership in the PORT, so a socket that lost
/// membership in the device would hear itself and look healthy.
fn group_membership_ifindexes(group: Ipv6Addr) -> Vec<u32> {
    let hex: String = group.octets().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::read_to_string("/proc/net/igmp6")
        .expect("INSTRUMENT MISSING: no /proc/net/igmp6")
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let idx: u32 = f.next()?.parse().ok()?;
            let _dev = f.next()?;
            (f.next()? == hex).then_some(idx)
        })
        .collect()
}

fn scene_config(ifindex: u32) -> DiscoveryConfig {
    DiscoveryConfig {
        group_id: DEFAULT_GROUP_ID.to_vec(),
        mcast_addr: compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Link,
        ),
        ifname: IFNAME.to_string(),
        ifindex,
        own_link_local: link_local().expect("link-local"),
        discovery_port: DISCOVERY_PORT,
        announce_interval: ANNOUNCE_INTERVAL,
    }
}

/// Wait for one's own echo. `None` — it did not arrive within the allotted time.
async fn wait_for_self_echo(
    events: &mut tokio::sync::mpsc::Receiver<DiscoveryEvent>,
    within: Duration,
) -> Option<Ipv6Addr> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        match tokio::time::timeout(left, events.recv()).await {
            Ok(Some(DiscoveryEvent::SelfEcho { .. })) => {
                return link_local();
            }
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => return None,
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// A POSITIVE CONTROL, and it is mandatory.
///
/// The whole acceptance of 2b reads "`SelfEcho` came / did not come". If `dummy` in the netns
/// does not return loopback at all, ALL arms become green by the absence of echo, and
/// the scene will read as coverage. The scene itself cannot tell this apart from a found
/// defect — therefore it must first see the echo on a working
/// socket. If it did not see it — it fails as a BROKEN INSTRUMENT, and the wording here
/// matters more than the failure itself.
#[test]
fn the_scene_hears_its_own_multicast_before_anything_is_broken() {
    if run_scene_in_netns("the_scene_hears_its_own_multicast_before_anything_is_broken") {
        return;
    }

    runtime().block_on(async move {
        let ifindex = recreate_dummy().await;
        let cfg = scene_config(ifindex);
        let group = cfg.mcast_addr;
        let label = std::sync::Arc::new(InterfaceLabel::probe(IFNAME));
        let mut discovery = start_discovery(vec![cfg], label).expect("discovery starts");

        let heard = wait_for_self_echo(&mut discovery.events, Duration::from_secs(5)).await;
        assert!(
            heard.is_some(),
            "INSTRUMENT BROKEN, not a defect found: dummy0 in netns did not return its own \
             multicast echo on a WORKING socket. Everything the scene says next about \
             the missing echo will be false by default"
        );

        assert_eq!(
            group_membership_ifindexes(group),
            vec![ifindex],
            "the kernel must record membership exactly on the index we asked for"
        );
    });
}

/// The outcome for which 2b exists: the interface is re-created under a running
/// node. The name is the same, the link-local is the same, the index is new — and the socket is
/// bound to the
/// old one.
///
/// The acceptance is double, and the second half is not decoration. `SelfEcho` alone
/// certifies "sending is alive AND loopback is alive", but NOT "membership on the right
/// device": the kernel delivers one's own echo by membership in the port, measured. A socket
/// that lost membership but kept the ability to send would pass such
/// an acceptance green while staying deaf to everything that arrives over the network. Therefore
/// membership is asked of the KERNEL via `/proc/net/igmp6` — an instrument outside
/// the mechanism being checked.
#[test]
fn a_new_ifindex_puts_the_node_back_on_the_group() {
    if run_scene_in_netns("a_new_ifindex_puts_the_node_back_on_the_group") {
        return;
    }

    runtime().block_on(async move {
        let first_index = recreate_dummy().await;
        let cfg = scene_config(first_index);
        let group = cfg.mcast_addr;
        let label = std::sync::Arc::new(InterfaceLabel::probe(IFNAME));
        let mut discovery = start_discovery(vec![cfg], label).expect("discovery starts");

        // A positive control — the same obligation as in the first scene.
        assert!(
            wait_for_self_echo(&mut discovery.events, Duration::from_secs(5))
                .await
                .is_some(),
            "INSTRUMENT BROKEN: no echo yet BEFORE the index change — nothing further can be believed"
        );
        assert_eq!(group_membership_ifindexes(group), vec![first_index]);

        // The fault itself.
        let second_index = recreate_dummy().await;
        assert_ne!(
            second_index, first_index,
            "INSTRUMENT BROKEN: re-creation did not change the index, there was no scene"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        loop {
            if group_membership_ifindexes(group) == vec![second_index] {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the node stayed in the group on indexes {:?} instead of the new {second_index}: \
                 the socket is bound to a device that no longer exists, and everything arriving \
                 over the network does not reach it",
                group_membership_ifindexes(group)
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        assert!(
            wait_for_self_echo(&mut discovery.events, Duration::from_secs(5))
                .await
                .is_some(),
            "membership moved, but its own echo did not return — sending still goes \
             to the old index"
        );
    });
}
