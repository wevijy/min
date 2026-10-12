// SPDX-License-Identifier: Apache-2.0
//! Find the link-local address and ifindex of our own interface for a given `ifname`.
//!
//! Under the hood: the `if-addrs` crate (a cross-platform wrapper over `getifaddrs(3)` on POSIX
//! and `GetAdaptersAddresses` on Windows). Semantically this is the same as what python-rns
//! does (`RNS/Interfaces/util/netinfo.py`, a forked copy of `netifaces`), only without unsafe FFI
//! in our code.

use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use if_addrs::{get_if_addrs, IfAddr};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Find the first `fe80::*` address and ifindex for interface `ifname`.
///
/// Mirrors the algorithm of `AutoInterface.__init__` (lines 232-245 of reference RNS):
/// iterate over AF_INET6 addresses and take the first that starts_with("fe80:"). If there is none,
/// the result is a `NotFound` error.
pub fn find_link_local(ifname: &str) -> io::Result<(Ipv6Addr, u32)> {
    let interfaces = get_if_addrs()?;
    for iface in interfaces {
        if iface.name != ifname {
            continue;
        }
        let IfAddr::V6(v6) = iface.addr else {
            continue;
        };
        if !v6.is_link_local() {
            continue;
        }
        let idx = iface.index.ok_or_else(|| {
            io::Error::other(format!("interface {ifname} has link-local but no ifindex"))
        })?;
        return Ok((v6.ip, idx));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no link-local IPv6 address found on interface {ifname}"),
    ))
}

/// `IFACE-AUTO-LIMITS` item 2: an interface suitable for AutoInterface, i.e. one
/// already selected for having a link-local IPv6 address.
///
/// A separate type rather than a tuple, for exactly one reason: **the selection rule must
/// be a pure function** that can be checked by a test on a synthetic
/// list. Otherwise it is verified only on the machine where it was written, and
/// "works on my machine" becomes the whole proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfaceCandidate {
    /// System interface name, e.g. `wlan0`.
    pub name: String,
    /// The interface's first link-local IPv6 address.
    pub addr: Ipv6Addr,
    /// System interface index.
    pub index: u32,
    /// `IFF_POINTOPOINT`. VPN/tunnel: it has no L2 segment on which
    /// neighbours are searched for.
    pub is_p2p: bool,
    /// Loopback interface; never suitable.
    pub is_loopback: bool,
    /// Operational status reported as down; never suitable.
    pub is_down: bool,
}

/// Names that are always skipped. The list mirrors the reference
/// (`AutoInterface.ALL_IGNORE_IFS` + `ANDROID_IGNORE_IFS`), but as **prefixes**:
/// the reference enumerates `rmnet0`..`rmnet7` by name, and on devices with
/// `rmnet_data0` its filter misses.
const IGNORED_IFACE_PREFIXES: &[&str] = &["lo", "dummy", "tun", "rmnet"];

/// Order of the adopted interfaces: Wi-Fi → wired → everything else (bridges,
/// docker, anyone with link-local).
fn iface_rank(name: &str) -> u8 {
    if name.starts_with("wlan") || name.starts_with("wl") {
        0
    } else if name.starts_with("eth") || name.starts_with("en") {
        1
    } else {
        2
    }
}

/// Whether a candidate is suitable for AutoInterface. It has its own name because
/// suitability is asked by TWO parties: the selection itself and the messages about what we
/// do not listen to. If they diverged, they would start calling different things "suitable", and
/// the diagnosis "a working interface is nearby" would stop meaning anything.
pub fn is_suitable(c: &IfaceCandidate) -> bool {
    !c.is_loopback
        && !c.is_down
        && !c.is_p2p
        && !IGNORED_IFACE_PREFIXES.iter().any(|p| c.name.starts_with(p))
}

/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: select EVERY suitable interface for
/// AutoInterface from the candidate list. A pure function — no clocks, sockets
/// or system calls inside.
///
/// The reference (`AutoInterface.py:215-250`) adopts each interface with a
/// link-local address at once instead of choosing one. Ranking here does not
/// select (every candidate is taken) — it only keeps the order of the returned
/// list (and of the log that prints it) deterministic between runs, instead of
/// following the order of `getifaddrs(3)`.
///
/// **How it differs from the reference and why.** The reference filters by
/// names only. Here `is_p2p` is filtered out as well, and not cosmetically: the
/// development machine has two interfaces with link-local — `wlan0` and `amn0`
/// (VPN, `POINTOPOINT`, MTU 1376). A point-to-point link has no broadcast
/// segment to look for neighbours on, so multicast there means zero neighbours
/// for sure and traffic into the tunnel. No reference list names `amn0`, nor
/// could it: tunnels are named anything, while their flag is always the same.
///
/// An empty list means nothing is suitable — the caller must say so out loud
/// rather than listen to emptiness.
pub fn select_all_auto_interfaces(candidates: &[IfaceCandidate]) -> Vec<&IfaceCandidate> {
    let mut out: Vec<&IfaceCandidate> = candidates.iter().filter(|c| is_suitable(c)).collect();
    out.sort_by(|a, b| {
        iface_rank(&a.name)
            .cmp(&iface_rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// Collect candidates from the system: interfaces that have a link-local IPv6 address.
pub fn list_iface_candidates() -> io::Result<Vec<IfaceCandidate>> {
    let mut out: Vec<IfaceCandidate> = Vec::new();
    for iface in get_if_addrs()? {
        let IfAddr::V6(v6) = &iface.addr else {
            continue;
        };
        if !v6.is_link_local() {
            continue;
        }
        let Some(index) = iface.index else {
            continue;
        };
        // One interface, one entry: it may have several
        // link-local addresses (privacy extensions), and we need the first one, as the
        // reference does.
        if out.iter().any(|c| c.name == iface.name) {
            continue;
        }
        out.push(IfaceCandidate {
            name: iface.name.clone(),
            addr: v6.ip,
            index,
            is_p2p: iface.is_p2p,
            is_loopback: iface.is_loopback(),
            is_down: iface.oper_status == if_addrs::IfOperStatus::Down,
        });
    }
    Ok(out)
}

/// `IFACE-AUTO-LIMITS` item 2 + `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: find EVERY
/// interface suitable for AutoInterface **without the user's help** — a thin
/// wrapper over [`select_all_auto_interfaces`] on the system's candidates.
///
/// Before item 2 the node required an explicit `--device <ifname>`, named by
/// someone who knows network interface names. What was adopted, and out of
/// what, goes to the log at `info`: without it "no neighbours visible" cannot
/// be told from "we listen on the wrong interface", and the two are cured differently.
pub fn find_all_auto_interfaces() -> io::Result<Vec<(String, Ipv6Addr, u32)>> {
    let candidates = list_iface_candidates()?;
    let seen: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    let chosen = select_all_auto_interfaces(&candidates);
    if chosen.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no interface suitable for AutoInterface: none of {:?} \
                 qualified (needs up, not loopback, not point-to-point, with link-local IPv6)",
                seen
            ),
        ));
    }
    info!(
        chosen = ?chosen.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        candidates = ?seen,
        "AutoInterface: interfaces accepted automatically (all suitable ones)"
    );
    Ok(chosen
        .into_iter()
        .map(|c| (c.name.clone(), c.addr, c.index))
        .collect())
}

/// `IFACE-AUTO-LIMITS` item 3: what happened to our own link-local
/// address between two probes.
///
/// Three outcomes, and they must be told apart — as with
/// [`CarrierEvent`](super::peer_table::CarrierEvent), they are cured differently.
/// `Changed` — the ordinary life of DHCPv6 / network change / privacy-extension rotation:
/// the network is intact, but all this time we were sending the peering hash of the OLD
/// address, and neighbours silently dropped it (`discovery.rs` computes the expected hash from
/// the source address of the datagram). `Vanished` — the interface has no address at all:
/// it went down, or an update is still in progress; it is not cured the same way.
///
/// The event is emitted on the TRANSITION, not on every probe: otherwise `Vanished` would fill
/// the log every 4 s and a real address change would be lost in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressEvent {
    /// The interface address has changed. Before item 3 closed, this was a silent death of
    /// discovery, indistinguishable from "no neighbours nearby".
    Changed {
        /// The previously known address.
        from: Ipv6Addr,
        /// The address now on the interface.
        to: Ipv6Addr,
    },
    /// The interface no longer has a link-local address. We deliberately do NOT forget the last
    /// known address (mirrors the reference: `AutoInterface.py:405-446`, where an empty answer
    /// from `list_addresses` also leaves `adopted_interfaces` as is) — otherwise there would be
    /// nothing to announce.
    Vanished,
    /// The address has reappeared after [`AddressEvent::Vanished`].
    Restored {
        /// The address now on the interface.
        to: Ipv6Addr,
    },
}

/// Watcher of our own link-local address.
///
/// Mirrors the block "Check that the link-local address has not changed"
/// (`AutoInterface.py:405-446`), but without clocks and without sockets: the comparison is
/// a pure function of the probe result, so an address change is replayed by the test
/// deterministically, instead of waiting for a real DHCPv6.
///
/// Difference from the reference in amount of work: RNS binds the data listener to the SPECIFIC
/// link-local (`AutoInterface.py:424-441`) and is forced to recreate the UDP server;
/// our `data::build_data_socket` listens on `[::]`, so the socket survives an address change
/// and only two things need updating — the peering hash in the announce and the filter self-echo.
pub struct LinkLocalWatcher {
    current: Option<Ipv6Addr>,
}

impl LinkLocalWatcher {
    /// Starting state — the address found when the node loaded.
    pub fn new(initial: Ipv6Addr) -> Self {
        Self {
            current: Some(initial),
        }
    }

    /// Last known address; `None` — right now the interface has none.
    pub fn current(&self) -> Option<Ipv6Addr> {
        self.current
    }

    /// Feed the result of a probe to [`find_link_local`].
    ///
    /// The order of the checks matters. `NotFound` is a fact about the interface ("no address
    /// there"), while any other `io::Error` is a failure of `getifaddrs(3)` itself, i.e. the
    /// absence of a fact. Lumping them into one branch would mean declaring the address gone and
    /// immediately restored on every sneeze of the syscall — a pair of false events where nothing
    /// happened.
    pub fn observe(&mut self, probe: &io::Result<(Ipv6Addr, u32)>) -> Option<AddressEvent> {
        match probe {
            Ok((addr, _ifindex)) => match self.current {
                Some(current) if current == *addr => None,
                Some(current) => {
                    self.current = Some(*addr);
                    Some(AddressEvent::Changed {
                        from: current,
                        to: *addr,
                    })
                }
                None => {
                    self.current = Some(*addr);
                    Some(AddressEvent::Restored { to: *addr })
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => match self.current {
                Some(_) => {
                    self.current = None;
                    Some(AddressEvent::Vanished)
                }
                None => None,
            },
            // This also covers "link-local present, but no ifindex" (:30) — we do not know a
            // usable address, but we have no grounds to claim that it is gone.
            // Leave the state alone.
            Err(_) => None,
        }
    }
}

/// `IFACE-AUTO-CARRY-FOUR` item 2: whether the interface ifindex has changed.
///
/// A separate fault from "address gone", and the two must not be confused. The index is not
/// bound to the name: re-creating the link (`ip link delete` + add), re-plugging a USB NIC,
/// moving to another netns, a driver reload — all of these give the SAME name and the SAME
/// link-local (it is derived from the MAC by EUI-64), but a NEW index. On such a probe
/// [`LinkLocalWatcher`] stays silent entirely, and legitimately so: the address did not change.
///
/// But the sockets are bound to the index — `set_multicast_if_v6(cfg.ifindex)` and
/// `join_multicast_v6(.., cfg.ifindex)` in `discovery::build_socket` take it
/// once at startup. What happens then was measured in a netns
/// (`unshare -Urn`, `dummy0` with a pinned MAC, index 2 → 3 with the same
/// `fe80::ff:fe00:1`), not inferred:
///
/// * **deaf**: group membership goes away together with the device —
///   `/proc/net/igmp6` is empty after re-creation, i.e. traffic arriving from the network on the
///   new `dummy0` never reaches the socket at all;
/// * **mute**: `sendto` to the stale index returns `ENETUNREACH`;
/// * but **not silently**: `announce_loop` reports `discovery announce send
///   failed` every `ANNOUNCE_INTERVAL`, and after a window of silence the carrier
///   detector fires. The first draft of this comment claimed the opposite ("silently, no
///   detector sees it") — the premise was true, the conclusion false.
///
/// So the value of a separate phrase lies not in the fact that otherwise nobody would notice,
/// but in the fact that those who notice name the WRONG cause: the carrier detector would say
/// "the hardware or a firewall is cutting it", while the fix is re-creating the socket.
///
/// Also, for the information of whoever writes the cure: our own echo via
/// `IPV6_MULTICAST_LOOP` is delivered according to port membership, not the device —
/// measured there too. A socket that has lost membership but kept the ability to send would
/// hear its own echo and look healthy. `SelfEcho` alone cannot be the acceptance check
/// for re-creating the socket.
///
/// Here there is ONLY detection and the phrase. Re-creating the sockets for the new index is a
/// separate item: it touches the `Arc<UdpSocket>` held inside the task, and that is a
/// different scope and a different acceptance.
///
/// A pure function, not a branch inside `tokio::spawn`: a decision living only inside the task
/// cannot be covered by a test — the same lesson that rebuilt `IFAC-DROP-SILENT`.
pub fn ifindex_change(known: u32, probe: &io::Result<(Ipv6Addr, u32)>) -> Option<u32> {
    match probe {
        // Zero is not an index but "don't know". It is rejected HERE, before all consumers,
        // and this is not a guard against the impossible: it was measured that the kernel
        // accepts `join_multicast_v6(.., 0)` and chooses the interface ITSELF. On a machine with
        // a single NIC it then works, that is, it hides the defect exactly where it is most
        // convenient to test. One guard, not two: a second one, in the rebuild loop, would be
        // unreachable and would guard air.
        Ok((_, 0)) => None,
        Ok((_, index)) if *index != known => Some(*index),
        // The same order of checks as [`LinkLocalWatcher::observe`]: a probe error is the
        // absence of a fact, not a fact about an index change.
        _ => None,
    }
}

/// Static label of the chosen interface — ONLY for messages.
///
/// `SINGLE-IFACE-CHOICE-NOT-REVISITED`. The distinction on which the whole design rests:
/// the supervisor and the address-refresh task must not **track** the interface (re-resolve it,
/// know its live state, depend on it in logic) — [`spawn_address_refresh`] rests on this. But
/// CARRYING a name, taken once at the moment of choice, is allowed: it does not change during
/// the life of the handle and affects no decision. Detection still belongs to `peer_table`;
/// here there is only the phrase.
///
/// Do not turn it into a source of decisions. If live state of neighbouring interfaces is ever
/// needed, that is a different mechanism and a different item.
#[derive(Debug, Clone, Default)]
pub struct InterfaceLabel {
    /// Name of the interface we are working on.
    pub chosen: String,
    /// Other SUITABLE (per [`is_suitable`]) interfaces that we do not
    /// listen to. An empty list and a non-empty one give DIFFERENT diagnoses, not a different
    /// tail of one phrase.
    pub others: Vec<String>,
}

impl InterfaceLabel {
    /// Take the label at start: who was chosen and who remained nearby.
    ///
    /// A thin wrapper over [`Self::from_candidates`] — exactly as
    /// [`find_all_auto_interfaces`] is over [`select_all_auto_interfaces`]. The system call is
    /// here and only here; the rule lives there and is checkable.
    pub fn probe(chosen: &str) -> Self {
        Self::from_candidates(chosen, &list_iface_candidates().unwrap_or_default())
    }

    /// Label from a ready list of candidates. A pure function.
    ///
    /// Suitability is asked with the same [`is_suitable`] as the selection, and this must stay
    /// so: otherwise "a suitable one is nearby" would start naming what
    /// [`select_all_auto_interfaces`] would never have taken.
    pub fn from_candidates(chosen: &str, candidates: &[IfaceCandidate]) -> Self {
        let others = candidates
            .iter()
            .filter(|c| c.name != chosen && is_suitable(c))
            .map(|c| c.name.clone())
            .collect();
        Self {
            chosen: chosen.to_string(),
            others,
        }
    }

    /// The tail "and nearby there are these". Empty when there are no others — otherwise the phrase
    /// would break off at the colon and promise a list that does not exist.
    fn others_clause(&self) -> String {
        if self.others.is_empty() {
            return String::new();
        }
        format!(
            "; there are suitable interfaces nearby that we do NOT listen on: {}. \
             The interface is chosen once at startup and is not re-evaluated — \
             to take another one, specify --device and restart the node",
            self.others.join(", ")
        )
    }

    /// Our own multicast echo never came back.
    ///
    /// The cause is named affirmatively ONLY when there are no other candidates.
    /// Otherwise "the hardware or a firewall is cutting it" would send a person to hunt for a
    /// firewall where a working interface stands right beside it.
    pub fn carrier_never_heard(&self) -> String {
        let chosen = &self.chosen;
        if self.others.is_empty() {
            format!(
                "auto_iface: own multicast on {chosen} did not return EVEN ONCE — \
                 likely the network hardware or firewall is dropping it; neighbours on this \
                 interface will not be found"
            )
        } else {
            format!(
                "auto_iface: own multicast on {chosen} did not return EVEN ONCE. \
                 The cause may be the network hardware or firewall{}",
                self.others_clause()
            )
        }
    }

    /// The echo was there and then disappeared.
    pub fn carrier_lost(&self) -> String {
        format!(
            "auto_iface: carrier on {} lost (no own multicast echo){}",
            self.chosen,
            self.others_clause()
        )
    }

    /// The echo came back.
    pub fn carrier_recovered(&self) -> String {
        format!("auto_iface: carrier on {} restored", self.chosen)
    }

    /// The interface no longer has a link-local address.
    ///
    /// It matters to say that the choice is NOT revisited: otherwise "we announce the last known
    /// one" reads as a temporary measure, while in fact the node would stay on the dead interface
    /// until restart.
    pub fn address_vanished(&self) -> String {
        format!(
            "auto_iface: {} has no link-local address anymore (interface down or \
             update in progress); announcing the last known one. The interface is not \
             re-evaluated: if it does not come back, the node stays deaf until \
             restart{}",
            self.chosen,
            self.others_clause()
        )
    }
    /// The interface ifindex has changed.
    ///
    /// Its own phrase, not a tail to [`Self::address_vanished`]: there the address is gone
    /// and there is nothing to announce; here the address is in place, the announce goes out,
    /// but into a socket bound to an index that no longer exists. The symptom is the same one
    /// visible to a person ("neighbours disappeared"), but the cause and the check differ, and
    /// the log must tell them apart.
    pub fn ifindex_changed(&self, from: u32, to: u32) -> String {
        format!(
            "auto_iface: {} changed ifindex ({from} → {to}) with the same address — the interface was re-created (re-plug, link re-up, netns). Sockets are bound to the old index at startup and are not re-created: on this interface the node is mute and deaf until restart{}",
            self.chosen,
            self.others_clause()
        )
    }
}

/// Start the background refresh of our own link-local address.
///
/// Returns a `watch` channel with the CURRENT address (read by the announce and both self-echo
/// filters) and a handle to the task. Writes to the channel only on `Changed`/`Restored` —
/// on `Vanished` the last known value stays, because "nothing" cannot be announced.
///
/// `interval` in production = [`PEER_JOB_INTERVAL`](super::group::PEER_JOB_INTERVAL):
/// in the reference this check lives right inside `peer_jobs`
/// (`AutoInterface.py:371-373,405`). For us it is a separate task — `peer_jobs`
/// (our `supervisor`) does not know the interface name, and the probe is also blocking.
pub(crate) fn spawn_address_refresh(
    ifname: String,
    initial: Ipv6Addr,
    initial_index: u32,
    interval: Duration,
    label: Arc<InterfaceLabel>,
) -> (
    watch::Receiver<Ipv6Addr>,
    watch::Receiver<u32>,
    JoinHandle<()>,
) {
    let (tx, rx) = watch::channel(initial);
    let (index_tx, index_rx) = watch::channel(initial_index);
    let task = tokio::spawn(async move {
        let mut watcher = LinkLocalWatcher::new(initial);
        let mut known_index = initial_index;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick of tokio is immediate, and there is nothing to compare on it: the address
        // was just read by the caller.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            // `get_if_addrs` is a netlink round-trip; it cannot be called on the runtime.
            let probe_ifname = ifname.clone();
            let Ok(probe) =
                tokio::task::spawn_blocking(move || find_link_local(&probe_ifname)).await
            else {
                return; // runtime is shutting down
            };
            // Before the address parsing and independent of it: when the index changes the
            // address is most often the same, and `observe` will return `None`.
            if let Some(new_index) = ifindex_change(known_index, &probe) {
                warn!("{}", label.ifindex_changed(known_index, new_index));
                known_index = new_index;
                // `IFACE-AUTO-CARRY-2b`: discovery no longer ends with a
                // phrase — the new index goes to whoever rebuilds the socket.
                if index_tx.send(new_index).is_err() {
                    return; // discovery stopped
                }
            }
            let new_addr = match watcher.observe(&probe) {
                Some(AddressEvent::Changed { from, to }) => {
                    warn!(
                        %ifname, %from, %to,
                        "auto_iface: own link-local address changed; \
                         peering hash recomputed, neighbours will reopen to us within PEERING_TIMEOUT"
                    );
                    Some(to)
                }
                Some(AddressEvent::Vanished) => {
                    warn!("{}", label.address_vanished());
                    None
                }
                Some(AddressEvent::Restored { to }) => {
                    info!(%ifname, %to, "auto_iface: link-local address returned");
                    Some(to)
                }
                None => None,
            };
            if let Some(addr) = new_addr {
                if tx.send(addr).is_err() {
                    return; // AutoInterface stopped
                }
            }
        }
    });
    (rx, index_rx, task)
}

#[cfg(test)]
mod tests {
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
}
