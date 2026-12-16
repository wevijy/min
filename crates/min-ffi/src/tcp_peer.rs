// SPDX-License-Identifier: Apache-2.0
//! TCP peers: a peer with an optional TLS name, connecting to it, and the reachability probe export.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

use super::*;

/// One TCP server for [`NodeApi::start_combined`] (several at once).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TcpPeer {
    /// `host:port`.
    pub addr: String,
    /// `id=` from a `min://node?…` link. `Some` makes the server fail-closed:
    /// it joins only after the node answers to that `dest_hash`.
    pub expect_id_hex: Option<String>,
    /// `w=` from the link: the connection goes through that
    /// wrapper profile or not at all — never plain TCP instead.
    #[uniffi(default = None)]
    pub wrapper: Option<String>,
    /// `k=` from the link: SPKI pin of a `t1` node, 64 hex.
    #[uniffi(default = None)]
    pub pin: Option<String>,
    /// `s=` from the link: SNI of a `t1` node.
    #[uniffi(default = None)]
    pub sni: Option<String>,
    /// TASK-776: the link's other roads to the same node — profiles 1…
    /// (`h1=&p1=…`), in the link's order, with `w`/`k`/`s` already
    /// inherited. This peer's own fields are profile 0.
    #[uniffi(default = [])]
    pub alternates: Vec<TcpProfile>,
    /// TASK-776: the profiles (0 is this peer's own, `i` is
    /// `alternates[i - 1]`) in the order to try them: the one that worked
    /// on this network first, then those whose network mark fits. Empty is
    /// the link's order; a profile left out is tried after the listed ones.
    #[uniffi(default = [])]
    pub try_order: Vec<u32>,
}

/// TASK-776: one more road to the node of a [`TcpPeer`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TcpProfile {
    /// `host:port`.
    pub addr: String,
    /// The wrapper of this road, as [`TcpPeer::wrapper`].
    #[uniffi(default = None)]
    pub wrapper: Option<String>,
    /// The SPKI pin, as [`TcpPeer::pin`].
    #[uniffi(default = None)]
    pub pin: Option<String>,
    /// The SNI, as [`TcpPeer::sni`].
    #[uniffi(default = None)]
    pub sni: Option<String>,
}

/// TASK-776: the roads of one connected node, to name the one that carries it.
pub(super) struct PeerRoads {
    /// `host:port` of each usable profile, by the index the transport knows it under.
    addrs: Vec<String>,
    working: min_transport::WorkingProfile,
}

impl PeerRoads {
    /// `host:port` of the profile that carried the last connection.
    pub(super) fn working_addr(&self) -> Option<String> {
        self.working.get().and_then(|i| self.addrs.get(i)).cloned()
    }
}

/// How one server of [`NodeApi::start_combined`] came out.
pub(super) enum TcpPeerStart {
    /// Connected (or retried in the background by its supervisor).
    Up(min_transport::TcpClientHandle, PeerRoads),
    /// Down or unusable this session; the others start.
    Skipped,
    /// TASK-517: it answered but did not confirm the `id=` of its link. It
    /// is not connected — the probe was its only connection — and the
    /// reason goes to the person; the others start.
    Refused(FfiError),
}

/// Connect one server of [`NodeApi::start_combined`].
///
/// A server that is down, or whose address does not resolve, is skipped
/// or retried in the background, so it never stops the others (decision of
/// 2026-09-23). A server that answers but is not the node its link names
/// is refused: fail-closed for that node, as NET-RENDEZVOUS item 3
/// requires, while the rest of the node starts (TASK-517, decision
/// 2026-11-01).
pub(super) async fn connect_tcp_peer(
    peer: &TcpPeer,
    config: &min_node::config::Config,
) -> Result<TcpPeerStart, FfiError> {
    let ifac = config
        .resolve_ifac()
        .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
    let addr = peer.addr.as_str();
    // TASK-776: profile 0 is the peer's own fields, then the alternates. A
    // profile with an unusable wrapper is left out — fail-closed for that
    // road only: no plain fallback, and the other roads still go.
    let own = TcpProfile {
        addr: peer.addr.clone(),
        wrapper: peer.wrapper.clone(),
        pin: peer.pin.clone(),
        sni: peer.sni.clone(),
    };
    // TASK-776: every road ends at the node profile 0 names, with its pin
    // and SNI — the person approved profile 0 alone; an unwrapped peer has
    // no node key to bind a road to and carries none. A peer that breaks it
    // is not connected at all, as `NodeUri.kt` refuses the link.
    let first_fields = (
        own.wrapper.as_deref(),
        own.pin.as_deref(),
        own.sni.as_deref(),
    );
    if let Some(bad) = peer.alternates.iter().position(|road| {
        !crate::node_link::road_agrees(
            first_fields,
            (
                road.wrapper.as_deref(),
                road.pin.as_deref(),
                road.sni.as_deref(),
            ),
        )
    }) {
        tracing::warn!(%addr, profile = bad + 1, "TCP server road to another node, refused");
        return Ok(TcpPeerStart::Skipped);
    }
    let mut usable: Vec<(usize, min_transport::ClientProfile)> = Vec::new();
    for (index, profile) in std::iter::once(&own).chain(&peer.alternates).enumerate() {
        let wrapper = profile
            .wrapper
            .as_deref()
            .map(|w| {
                ClientObfs::parse(w)?
                    .with_tls_fields(profile.pin.as_deref(), profile.sni.as_deref())
            })
            .transpose();
        match wrapper {
            Ok(obfs) => usable.push((
                index,
                min_transport::ClientProfile {
                    addr: profile.addr.clone(),
                    obfs,
                },
            )),
            Err(e) => {
                tracing::warn!(%addr, profile = index, error = %e, "TCP server wrapper unusable, profile skipped");
            }
        }
    }
    if usable.is_empty() {
        return Ok(TcpPeerStart::Skipped);
    }
    // The try order in the indices of `usable`.
    let mut order: Vec<usize> = peer
        .try_order
        .iter()
        .filter_map(|i| usable.iter().position(|(index, _)| *index == *i as usize))
        .collect();
    for pos in 0..usable.len() {
        if !order.contains(&pos) {
            order.push(pos);
        }
    }
    let addrs: Vec<String> = usable.iter().map(|(_, p)| p.addr.clone()).collect();
    let profiles: Vec<min_transport::ClientProfile> = usable.into_iter().map(|(_, p)| p).collect();

    // TASK-778 AC#3: the `id=` check runs on the connection the node then
    // keeps, not on a probe closed before the real one opens.
    let mut first = None;
    if let Some(hex_id) = peer.expect_id_hex.as_deref() {
        let expect = parse_dest_hash(hex_id)?;
        let mut reached = None;
        for &pos in &order {
            let profile = &profiles[pos];
            match TcpAnnounceClient::connect_obfs(
                &profile.addr,
                ifac.clone(),
                profile.obfs.as_ref(),
            )
            .await
            {
                Ok(probe) => {
                    reached = Some((pos, probe));
                    break;
                }
                Err(e) => {
                    tracing::warn!(%addr, via = %profile.addr, error = %e, "verified TCP server unreachable on this profile");
                }
            }
        }
        // Unverifiable while down: not connected this session.
        let Some((pos, mut probe)) = reached else {
            tracing::warn!(%addr, "verified TCP server unreachable, skipped");
            return Ok(TcpPeerStart::Skipped);
        };
        let verified =
            resolve_via_path_request_with_retries(&mut probe, expect, NODE_ID_VERIFY_TIMEOUT).await;
        if let Err(e) = verified {
            probe.close().await.ok();
            tracing::warn!(%addr, error = %e, "TCP node not confirmed, refused");
            return Ok(TcpPeerStart::Refused(FfiError::Transport(format!(
                "node not confirmed: dest_hash {} from link did not reply within \
                 {NODE_ID_VERIFY_TIMEOUT:?}: {e}",
                hex::encode(expect)
            ))));
        }
        first = Some(min_transport::OpenConnection {
            profile: pos,
            client: probe,
        });
    }
    match min_transport::connect_supervised_profiles(profiles, &order, ifac, first).await {
        Ok(client) => {
            let roads = PeerRoads {
                addrs,
                working: client.working_profile(),
            };
            Ok(TcpPeerStart::Up(client, roads))
        }
        Err(e) => {
            tracing::warn!(%addr, error = %e, "TCP server address unresolved, skipped");
            Ok(TcpPeerStart::Skipped)
        }
    }
}

/// An endpoint hint: "the node with this wrapper key listens at `addr`".
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EndpointHint {
    /// The `<pub>` of the node's `w=n1.`/`w=t1.`, 64 hex.
    pub node_key_hex: String,
    /// `host:port`; an IPv6 host is bracketed.
    pub addr: String,
}

/// How long [`probe_node`] waits for the wrapper handshake. A node without
/// the key never answers (it holds the socket silently), so this bounds the
/// probe rather than the handshake's own, longer timeout.
pub(super) const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether the node at `peer.addr` completes the handshake of
/// `peer.wrapper` — which only the holder of the key in `w` can. Android calls
/// it on an endpoint hint before moving a saved node to the hinted address,
/// so a forged hint costs one failed probe, never the working address. A link
/// without a wrapper cannot be checked and is `false`.
#[uniffi::export(async_runtime = "tokio")]
pub async fn probe_node(peer: TcpPeer) -> bool {
    let Some(wrapper) = peer.wrapper.as_deref() else {
        return false;
    };
    let wrapper = match ClientObfs::parse(wrapper)
        .and_then(|w| w.with_tls_fields(peer.pin.as_deref(), peer.sni.as_deref()))
    {
        Ok(wrapper) => wrapper,
        Err(e) => {
            tracing::warn!(addr = %peer.addr, error = %e, "probe: wrapper unusable");
            return false;
        }
    };
    let connect = TcpAnnounceClient::connect_obfs(&peer.addr, None, Some(&wrapper));
    match tokio::time::timeout(PROBE_TIMEOUT, connect).await {
        Ok(Ok(mut client)) => {
            client.close().await.ok();
            true
        }
        Ok(Err(e)) => {
            tracing::info!(addr = %peer.addr, error = %e, "probe: handshake failed");
            false
        }
        Err(_) => {
            tracing::info!(addr = %peer.addr, "probe: no answer from the node");
            false
        }
    }
}
