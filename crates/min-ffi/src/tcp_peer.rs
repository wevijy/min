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
}

/// How one server of [`NodeApi::start_combined`] came out.
pub(super) enum TcpPeerStart {
    /// Connected (or retried in the background by its supervisor).
    Up(min_transport::TcpClientHandle),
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
    let wrapper = match peer
        .wrapper
        .as_deref()
        .map(|w| ClientObfs::parse(w)?.with_tls_fields(peer.pin.as_deref(), peer.sni.as_deref()))
        .transpose()
    {
        Ok(wrapper) => wrapper,
        Err(e) => {
            // Fail-closed for this server only: no plain fallback, and the
            // other servers still start.
            tracing::warn!(%addr, error = %e, "TCP server wrapper unusable, skipped");
            return Ok(TcpPeerStart::Skipped);
        }
    };
    if let Some(hex_id) = peer.expect_id_hex.as_deref() {
        let expect = parse_dest_hash(hex_id)?;
        let mut probe =
            match TcpAnnounceClient::connect_obfs(addr, ifac.clone(), wrapper.as_ref()).await {
                Ok(probe) => probe,
                Err(e) => {
                    // Unverifiable while down: not connected this session.
                    tracing::warn!(%addr, error = %e, "verified TCP server unreachable, skipped");
                    return Ok(TcpPeerStart::Skipped);
                }
            };
        let verified =
            resolve_via_path_request_with_retries(&mut probe, expect, NODE_ID_VERIFY_TIMEOUT).await;
        probe.close().await.ok();
        if let Err(e) = verified {
            tracing::warn!(%addr, error = %e, "TCP node not confirmed, refused");
            return Ok(TcpPeerStart::Refused(FfiError::Transport(format!(
                "node not confirmed: dest_hash {} from link did not reply within \
                 {NODE_ID_VERIFY_TIMEOUT:?}: {e}",
                hex::encode(expect)
            ))));
        }
    }
    match min_transport::connect_supervised_obfs(addr, ifac, wrapper).await {
        Ok(client) => Ok(TcpPeerStart::Up(client)),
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
