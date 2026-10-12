// SPDX-License-Identifier: Apache-2.0
//! Pure-function core of AutoInterface: computing the multicast group address and peering hash.
//!
//! All functions are deterministic — no sockets, no I/O — so they are unit-tested
//! against the reference RNS 1.2.5 values.
//!
//! Reference: `python-rns/RNS/Interfaces/AutoInterface.py`:
//! - `__init__` lines 202-212 — the multicast group formula.
//! - `peer_announce` line 494 — the peering hash formula.
//! - `descope_linklocal` lines 80-85.

use std::net::Ipv6Addr;
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Default group_id (`AutoInterface.DEFAULT_GROUP_ID = "reticulum".encode("utf-8")`).
pub const DEFAULT_GROUP_ID: &[u8] = b"reticulum";
/// `AutoInterface.DEFAULT_DISCOVERY_PORT = 29716` — multicast UDP.
pub const DEFAULT_DISCOVERY_PORT: u16 = 29716;
/// `AutoInterface.DEFAULT_DATA_PORT = 42671` — unicast UDP for Reticulum packets.
pub const DEFAULT_DATA_PORT: u16 = 42671;

/// Unicast port of the reverse announce: `discovery_port + 1` (`AutoInterface.py:173`).
///
/// This is NOT style and not a reserve for the future — a reverse to `discovery_port`
/// the reference does not physically hear. It binds its own multicast socket to the multicast
/// address itself (`AutoInterface.py:290-296`), so the kernel does not hand it a unicast datagram
/// with a foreign destination IP at all; for unicast it has
/// a separate socket on `link_local%ifname:discovery_port+1` (`:256-269`),
/// and it sends its reverses there too (`:482`). Both sockets feed the same
/// `discovery_handler` (`:300-305`), that is, their validation is shared.
///
/// `None` only when `discovery_port == 65535`: there is no next port.
/// In this case the reference fails inside `getaddrinfo`; we refuse out loud.
pub fn unicast_discovery_port(discovery_port: u16) -> Option<u16> {
    discovery_port.checked_add(1)
}

/// Length of the peering hash = `Identity.HASHLENGTH // 8 = 32` bytes (full SHA-256).
pub const PEERING_HASH_LEN: usize = 32;

/// Cap on the AutoInterface peer table.
///
/// `AUTOIFACE-PEER-TABLE-UNCAPPED`: there was no cap at all, and the only gate was
/// [`peering_hash`] from [`DEFAULT_GROUP_ID`], that is, from a **public constant
/// of RNS**, not from a secret. Measurement: 200,000 sources → 200,000 entries, 0
/// refusals, 200,000 reverse-announce targets in one tick, RSS +18.8 MB. The second
/// half of the harm is reflection: the reverse target is chosen by the attacker, who names
/// the addressee by the source address.
///
/// The number is not derived from the reference (RNS has no cap) — it is our policy:
/// an L2 segment with more than 256 Min nodes is not the case for which it is worth
/// keeping an unbounded table, and the cost of the cap at 256 peers is 256
/// 32-byte datagrams per tick.
pub const MAX_PEERS: usize = 256;

/// How many peers of ONE interface (scope) may sit in the table unconfirmed —
/// admitted by a peering hash, but no data frame accepted from them yet.
///
/// `TASK-204` (AUTOIFACE-PEER-TABLE-SPOOF): the peering hash proves only
/// knowledge of the group id, public by default, so a LAN neighbour can name
/// any number of spoofed link-local sources. Before this quota such a flood
/// took all [`MAX_PEERS`] slots and every later real peer was refused. Now
/// spoofed entries compete only for this quota of their own interface, a
/// newcomer replaces the oldest unconfirmed entry there, and a peer whose
/// traffic was accepted leaves the quota and cannot be displaced.
///
/// The value is policy, not measurement: a quarter of the table keeps three
/// quarters for confirmed peers, and more than 64 Min nodes appearing on one
/// segment within one confirmation window is not the case worth designing for.
pub const MAX_UNCONFIRMED_PER_SCOPE: usize = MAX_PEERS / 4;

/// Unicast link-local, `fe80::/10`.
///
/// There is no `Ipv6Addr::is_unicast_link_local` in stable std (feature `ip`),
/// so the predicate is local; the check is the same — the top 10 bits.
pub fn is_unicast_link_local(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfe80
}

/// Whether a datagram from this source can be from an L2 neighbour at all.
///
/// `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: all three UDP sockets listen on `[::]`,
/// whereas the reference binds each to a link-local with the interface's scope
/// (`AutoInterface.py:292-296`, `:268-269`, `:333-337`). The bind must not change —
/// our link-local changes under us (`IFACE-AUTO-LIMITS` item 3), and a socket
/// pinned to an address would go silently deaf after a change (the reason is recorded in
/// `discovery::build_unicast_socket`). Therefore the boundary moves to reception.
///
/// Loopback is deliberately let through: it is not reachable from outside the host by
/// definition, and two Min processes on one machine are a declared scenario
/// (`SO_REUSEPORT` in both `build_*_socket`, `IPV6_MULTICAST_LOOP=1`).
/// Exactly what the record named is cut off: VPN/tun/tethering/docker bridge and
/// routable IPv6 from outside — for them the source is neither link-local nor loopback.
pub fn is_link_neighbour_source(addr: Ipv6Addr) -> bool {
    is_unicast_link_local(addr) || addr.is_loopback()
}

/// Whether the datagram arrived on the very interface we work on.
///
/// The second half of [`is_link_neighbour_source`]: the address `fe80::1` exists on
/// every L2 at once, and without a scope check the same neighbour,
/// arriving via the docker bridge, is indistinguishable from a Wi-Fi neighbour. The kernel puts
/// `sin6_scope_id` = the ifindex of the receiving interface, exactly for link-local
/// sources — `data::recv_loop` already relies on this (BUG-2).
///
/// A non-link-local source (loopback) has no scope, and there is nothing to require of it:
/// such a source is local to the host by definition.
pub fn scope_matches_interface(addr: Ipv6Addr, scope_id: u32, own_ifindex: u32) -> bool {
    !is_unicast_link_local(addr) || scope_id == own_ifindex
}

/// Default period between multicast peering announces, used as
/// `announce_interval` of the default discovery config.
pub const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(1600);
/// Period of the peer job: the peer-table tick in the supervisor and the
/// re-query of our own interface address.
pub const PEER_JOB_INTERVAL: Duration = Duration::from_secs(4);
/// A peer not heard for longer than this is removed from the peer table.
pub const PEERING_TIMEOUT: Duration = Duration::from_secs(22);

/// `AutoInterface.MCAST_ECHO_TIMEOUT = 6.5` (`AutoInterface.py:63`).
///
/// `IFACE-AUTO-LIMITS` item 4: how long we wait for OUR OWN multicast to come back before
/// deeming the carrier lost. Not to be confused with [`PEERING_TIMEOUT`] — that one is about
/// foreign packets ("the neighbour went silent"); this one is about our own ("we ourselves are
/// not heard").
pub const MCAST_ECHO_TIMEOUT: Duration = Duration::from_millis(6500);
/// `announce_interval × 3.25 ≈ 5200 ms`.
pub const REVERSE_PEERING_INTERVAL: Duration = Duration::from_millis(5200);

/// Multicast address type, the first nibble after `ff`.
/// `MULTICAST_PERMANENT_ADDRESS_TYPE = "0"`, `TEMPORARY = "1"` (default).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MulticastAddressType {
    /// Permanently assigned multicast address (nibble `0`).
    Permanent = 0,
    /// Transient multicast address (nibble `1`), the default.
    Temporary = 1,
}

impl MulticastAddressType {
    /// The nibble placed right after `ff` in the group address.
    pub fn as_nibble(self) -> u8 {
        self as u8
    }
}

/// Multicast scope, the second nibble after `ff`. Default = `Link`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MulticastScope {
    /// Link-local scope (nibble `2`).
    Link = 0x2,
    /// Admin-local scope (nibble `4`).
    Admin = 0x4,
    /// Site-local scope (nibble `5`).
    Site = 0x5,
    /// Organisation-local scope (nibble `8`).
    Organisation = 0x8,
    /// Global scope (nibble `e`).
    Global = 0xe,
}

impl MulticastScope {
    /// The nibble placed second after `ff` in the group address.
    pub fn as_nibble(self) -> u8 {
        self as u8
    }
}

/// Compute the multicast group address.
///
/// Algorithm (mirrors `AutoInterface.__init__` lines 202-212):
/// 1. `g = SHA-256(group_id)` (32 bytes).
/// 2. Form 6 u16 groups from bytes `g[2..14]` big-endian: `(g[2*i+2]<<8)|g[2*i+3]`.
/// 3. Address = `ff{type}{scope}:0:G0:G1:G2:G3:G4:G5`.
///
/// Bytes `g[0..2]` and `g[14..32]` are not used — this is by design in the reference RNS.
pub fn compute_multicast_group(
    group_id: &[u8],
    addr_type: MulticastAddressType,
    scope: MulticastScope,
) -> Ipv6Addr {
    let g = Sha256::digest(group_id);
    let first_segment: u16 =
        0xff00 | ((addr_type.as_nibble() as u16) << 4) | (scope.as_nibble() as u16);
    let second_segment: u16 = 0; // corresponds to `gt = "0"` in the reference.
    let group_segments: [u16; 6] = [
        u16::from_be_bytes([g[2], g[3]]),
        u16::from_be_bytes([g[4], g[5]]),
        u16::from_be_bytes([g[6], g[7]]),
        u16::from_be_bytes([g[8], g[9]]),
        u16::from_be_bytes([g[10], g[11]]),
        u16::from_be_bytes([g[12], g[13]]),
    ];
    Ipv6Addr::new(
        first_segment,
        second_segment,
        group_segments[0],
        group_segments[1],
        group_segments[2],
        group_segments[3],
        group_segments[4],
        group_segments[5],
    )
}

/// "Descope" of a link-local address, as the reference RNS does before hashing:
/// 1. Strip `%ifname` suffix (Linux/macOS zone-id).
/// 2. `fe80:N::` → `fe80::` (BSD embedded scope replacement).
///
/// This is critical: the peering hash is computed over the STRING form, and the same address
/// in different forms gives different hashes.
pub fn descope_link_local(addr: &str) -> String {
    // (1) strip everything after '%'
    let without_zone = match addr.find('%') {
        Some(i) => &addr[..i],
        None => addr,
    };
    // (2) replace "fe80:<hex>::" with "fe80::" — but ONLY if there is a fe80: prefix
    //     followed by a sequence of hex chars + `::`. We leave `fe80::*` alone (no hex before
    //     `::`).
    if let Some(rest) = without_zone.strip_prefix("fe80:") {
        // rest starts with hex+'::' or directly with ':' (i.e. `fe80::...`).
        if rest.starts_with(':') {
            return without_zone.to_string(); // already `fe80::*`, leave it alone.
        }
        // Find the first `::` in rest.
        if let Some(idx) = rest.find("::") {
            // Check that rest[..idx] consists of hex chars (0-9a-f).
            let prefix = &rest[..idx];
            if !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_hexdigit()) {
                let suffix = &rest[idx + 2..]; // the part after `::`
                return format!("fe80::{suffix}");
            }
        }
    }
    without_zone.to_string()
}

/// Peering hash: `SHA-256(group_id || ipv6_addr_str.utf8)`. 32 bytes.
///
/// `ipv6_addr_str` must already be descoped (`descope_link_local`). Wire-compat —
/// the receiver computes the same hash from the sender's address.
pub fn peering_hash(group_id: &[u8], ipv6_addr_str: &str) -> [u8; PEERING_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(group_id);
    hasher.update(ipv6_addr_str.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; PEERING_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tripwire on the NUMBER. A separate arm is needed because the production check
    /// ("the reverse goes where the unicast socket listens") is bound to the offset
    /// BY NAME: change `+1` to `+2` — and both sending and receiving move together, and
    /// the link with the reference breaks silently. Here stands a literal, and it turns red.
    #[test]
    fn the_unicast_discovery_port_is_pinned_to_the_reference_number() {
        assert_eq!(
            unicast_discovery_port(DEFAULT_DISCOVERY_PORT),
            Some(29717),
            "the reference listens for the reverse on 29717 (`AutoInterface.py:173,256-269,482`); \
             if the number changes, it stops matching rnsd"
        );
        assert_eq!(
            unicast_discovery_port(u16::MAX),
            None,
            "no port beyond 65535"
        );
    }

    /// Golden — sha256("reticulum")[:32 hex] = first 16 bytes = eac4d70bfb1c16e45e39485e31e1f5cc.
    /// Checked against `python-rns` when the 3d wire format was analysed.
    #[test]
    fn multicast_group_link_temporary_default() {
        let g = compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Link,
        );
        let expected: Ipv6Addr = "ff12:0:d70b:fb1c:16e4:5e39:485e:31e1".parse().unwrap();
        assert_eq!(g, expected, "expected {expected}, got {g}");
    }

    #[test]
    fn multicast_group_link_permanent() {
        let g = compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Permanent,
            MulticastScope::Link,
        );
        let expected: Ipv6Addr = "ff02:0:d70b:fb1c:16e4:5e39:485e:31e1".parse().unwrap();
        assert_eq!(g, expected);
    }

    #[test]
    fn multicast_group_admin_temporary() {
        let g = compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Admin,
        );
        let expected: Ipv6Addr = "ff14:0:d70b:fb1c:16e4:5e39:485e:31e1".parse().unwrap();
        assert_eq!(g, expected);
    }

    #[test]
    fn descope_strips_zone_id() {
        assert_eq!(descope_link_local("fe80::1%eth0"), "fe80::1");
        assert_eq!(descope_link_local("fe80::a:b%wlan0"), "fe80::a:b");
    }

    #[test]
    fn descope_replaces_embedded_scope() {
        // BSD embedded scope: `fe80:N::` → `fe80::`.
        assert_eq!(descope_link_local("fe80:0::1"), "fe80::1");
        // Multi-character hex.
        assert_eq!(descope_link_local("fe80:a1f::42"), "fe80::42");
    }

    #[test]
    fn descope_leaves_clean_addresses_alone() {
        assert_eq!(descope_link_local("fe80::1"), "fe80::1");
        assert_eq!(descope_link_local("::1"), "::1");
        // Without the `fe80:` prefix — we leave everything alone.
        assert_eq!(descope_link_local("2001:db8::1"), "2001:db8::1");
    }

    /// `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: enumeration of the scene, not an example.
    ///
    /// Each address is named together with how it arrives at the `[::]` socket:
    /// these are exactly the sources the record named as reachable outside their L2.
    #[test]
    fn only_link_local_and_loopback_pass_as_neighbours() {
        let accepted = [
            "fe80::1",         // neighbour on L2
            "fe80::ff:fe00:1", // the same one, by EUI-64
            "febf::1",         // upper bound of fe80::/10
            "::1",             // a second Min process on this machine
        ];
        let refused = [
            "2001:db8::1", // routable global — "from outside"
            "fd00::1",     // ULA: docker bridge, tethering
            "fec0::1",     // site-local, below the fe80::/10 boundary
            "fe7f::1",     // one bit outside the prefix
            "::",          // unspecified
            "ff02::1",     // multicast is never a LEGAL source
        ];
        for a in accepted {
            let addr: Ipv6Addr = a.parse().unwrap();
            assert!(is_link_neighbour_source(addr), "{a} must be accepted");
        }
        for a in refused {
            let addr: Ipv6Addr = a.parse().unwrap();
            assert!(!is_link_neighbour_source(addr), "{a} must be rejected");
        }
        assert_eq!(
            accepted.len() + refused.len(),
            10,
            "10 sources examined: a mismatch means the scene was trimmed"
        );
    }

    #[test]
    fn peering_hash_default_group_fe80_1() {
        let h = peering_hash(DEFAULT_GROUP_ID, "fe80::1");
        // Golden from the reference RNS:
        //   SHA-256(b"reticulum" + b"fe80::1") = 97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163
        let expected = "97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163";
        assert_eq!(hex::encode(h), expected);
    }

    #[test]
    fn peering_hash_default_group_fe80_abcd() {
        let h = peering_hash(DEFAULT_GROUP_ID, "fe80::abcd");
        let expected = "6baf1d796fef3f836a2c27b79d57f745633d6b38ad50d0d5d3a2db92d7d3a823";
        assert_eq!(hex::encode(h), expected);
    }
}
