// SPDX-License-Identifier: Apache-2.0
use super::*;

use min_node::config::TransportMode;

/// A directory of its own per test, under the system temp directory.
fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("min-cli-serve-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn args(host: Option<&str>, port: Option<u16>, role: Option<RoleArg>) -> ServeArgs {
    ServeArgs {
        home: None,
        host: host.map(str::to_owned),
        port,
        also: Vec::new(),
        role,
        plain: false,
        label: None,
        show_link: false,
    }
}

const HOST: &str = "203.0.113.7";

/// AC#1: one start on an empty directory makes the node and its link —
/// a random high port, the wrapper inside TLS with its pin, and in the mail
/// role the `id=` of the node's storage address; the config is a service's.
#[test]
fn serve_first_start_prints_a_node_link() {
    let dir = scratch("first");
    let home = NodeHome::at(dir.clone()).unwrap();
    let p = prepare(&home, &args(Some(HOST), None, Some(RoleArg::Mail)), None).unwrap();

    assert!(p.created, "the first start makes the identity");
    assert!(
        (RANDOM_PORT_FIRST..=RANDOM_PORT_LAST).contains(&p.port),
        "port {}",
        p.port
    );
    let head = format!("min://node?h={HOST}&p={}&w=t1.", p.port);
    assert!(p.link.starts_with(&head), "{}", p.link);
    assert!(p.link.contains("&k="), "the TLS pin: {}", p.link);
    let id = Destination::single_input(&p.me.public(), LXMF_APP_NAME, &[PROPAGATION_ASPECT])
        .unwrap()
        .hex_hash();
    assert!(p.link.ends_with(&format!("&id={id}")), "{}", p.link);

    assert_eq!(p.cfg.transport.mode, TransportMode::On);
    assert!(p.cfg.propagation.enabled && p.cfg.announce.answers_permanent);
    assert!(
        p.cfg.announce.endpoint.is_some(),
        "the wrapped node announces its address"
    );
    for file in [
        home.identity(),
        home.wrap(),
        home.tls(),
        home.port(),
        home.role(),
    ] {
        assert!(file.exists(), "{} is made", file.display());
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// AC#2: a second start on the same directory, with no flags, is the same
/// node and prints the same link byte for byte. Control: without the
/// identity file the link changes — the comparison sees the node.
#[test]
fn serve_restart_prints_the_same_link() {
    let dir = scratch("restart");
    let home = NodeHome::at(dir.clone()).unwrap();
    let first = prepare(&home, &args(Some(HOST), None, Some(RoleArg::Mail)), None).unwrap();
    let again = prepare(&home, &args(Some(HOST), None, None), None).unwrap();
    assert!(!again.created);
    assert_eq!(again.link, first.link);
    assert_eq!((again.port, again.role), (first.port, RoleArg::Mail));

    std::fs::remove_file(home.identity()).unwrap();
    let other = prepare(&home, &args(Some(HOST), None, None), None).unwrap();
    assert!(other.created);
    assert_ne!(other.link, first.link, "another identity, another link");
    let _ = std::fs::remove_dir_all(dir);
}

/// A flag given later wins and is remembered; the relay role hands out no
/// `id=`, the address of a storage it does not have.
#[test]
fn a_later_flag_is_remembered() {
    let dir = scratch("flags");
    let home = NodeHome::at(dir.clone()).unwrap();
    let _ = prepare(&home, &args(Some(HOST), None, Some(RoleArg::Mail)), None).unwrap();
    let relay = prepare(
        &home,
        &args(Some(HOST), Some(4_443), Some(RoleArg::Relay)),
        None,
    )
    .unwrap();
    let later = prepare(&home, &args(Some(HOST), None, None), None).unwrap();
    assert_eq!((later.port, later.role), (4_443, RoleArg::Relay));
    assert_eq!(later.link, relay.link);
    assert!(!later.link.contains("&id="), "{}", later.link);
    assert!(!later.cfg.propagation.enabled);
    let _ = std::fs::remove_dir_all(dir);
}

/// Without `--host` the address found on the machine is taken; with none
/// found the start is refused and names `--host`.
#[test]
fn the_host_comes_from_the_machine_or_from_the_flag() {
    let dir = scratch("host");
    let home = NodeHome::at(dir.clone()).unwrap();
    let found: IpAddr = "198.51.100.4".parse().unwrap();
    let p = prepare(&home, &args(None, None, None), Some(found)).unwrap();
    assert!(
        p.link.starts_with("min://node?h=198.51.100.4&p="),
        "{}",
        p.link
    );
    let refused = prepare(&home, &args(None, None, None), None)
        .err()
        .expect("no host, no start");
    assert!(refused.to_string().contains("--host"), "{refused}");
    let _ = std::fs::remove_dir_all(dir);
}

/// A `--host` given once is remembered and wins over the address found on
/// the machine: in a container with a port mapping the machine's address is
/// the container's, and the operator should not have to repeat the flag.
/// Control: an address found on the machine is not written, so a VPS whose
/// address changes is found anew.
#[test]
fn a_given_host_is_remembered_over_the_machine() {
    let dir = scratch("host-kept");
    let home = NodeHome::at(dir.clone()).unwrap();
    let found: IpAddr = "198.51.100.4".parse().unwrap();
    let first = prepare(&home, &args(Some(HOST), None, None), None).unwrap();
    let later = prepare(&home, &args(None, None, None), Some(found)).unwrap();
    assert_eq!(later.link, first.link);
    assert!(
        later.link.starts_with(&format!("min://node?h={HOST}&p=")),
        "{}",
        later.link
    );

    let other = scratch("host-found");
    let fresh = NodeHome::at(other.clone()).unwrap();
    let _ = prepare(&fresh, &args(None, None, None), Some(found)).unwrap();
    assert!(!fresh.host().exists(), "a found address is not remembered");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other);
}

/// `--plain` serves no wrapper: no `w=`, no pin, no announced address.
#[test]
fn plain_serves_no_wrapper() {
    let dir = scratch("plain");
    let home = NodeHome::at(dir.clone()).unwrap();
    let mut a = args(Some(HOST), Some(4_444), None);
    a.plain = true;
    let p = prepare(&home, &a, None).unwrap();
    assert_eq!(p.link, format!("min://node?h={HOST}&p=4444"));
    assert!(p.wrap.is_none() && p.cfg.announce.endpoint.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn only_public_addresses_count_as_found() {
    for private in [
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.2",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "::1",
        "fd00::1",
        "fe80::1",
        "2001:db8::1",
    ] {
        assert!(!is_public(private.parse().unwrap()), "{private}");
    }
    for public in ["203.0.112.9", "8.8.8.8", "2a00:1450::1"] {
        assert!(is_public(public.parse().unwrap()), "{public}");
    }
}

/// TASK-776/778 AC#1: the port is a field of each road. `--also` adds
/// roads to the link after the node's own, is remembered like `--port`, and
/// the node listens on each one without a host of its own. A plain node
/// takes no `--also`: without the wrapper's key nothing binds a second road
/// to the node the person approves.
#[test]
fn also_roads_go_into_the_link_and_are_remembered() {
    let dir = scratch("also");
    let home = NodeHome::at(dir.clone()).unwrap();
    let mut a = args(Some(HOST), Some(24_123), None);
    a.also = ["443/wifi", "198.51.100.9:8443"]
        .iter()
        .map(|t| AlsoProfile::parse(t).unwrap())
        .collect();
    let first = prepare(&home, &a, None).unwrap();
    assert!(
        first
            .link
            .contains(&format!("&h1={HOST}&p1=443&m1=w&h2=198.51.100.9&p2=8443")),
        "{}",
        first.link
    );
    assert_eq!(
        listen_ports(&first),
        vec![24_123, 443],
        "the operator's road is not ours to bind"
    );

    let again = prepare(&home, &args(Some(HOST), None, None), None).unwrap();
    assert_eq!(again.link, first.link, "the roads are remembered");

    let mut plain = args(Some(HOST), None, None);
    plain.plain = true;
    let refused = prepare(&home, &plain, None)
        .err()
        .expect("plain with roads");
    assert!(format!("{refused:#}").contains("--also"), "{refused:#}");
    let _ = std::fs::remove_dir_all(dir);
}
