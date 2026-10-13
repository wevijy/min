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
mod tests;
