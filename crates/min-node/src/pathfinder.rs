// SPDX-License-Identifier: Apache-2.0
//! Path-request resolver: send a path request, wait for a path response (announce
//! from a relay), then bind the address to the key via part A of the PQ bundle over the Link, and
//! return the PQ-bound `PublicIdentity` of the destination.
//!
//! Used by one-shot CLI commands (`min send`), not by the event loop.
//! Therefore it works on top of [`TcpAnnounceClient`], not [`Transport`].
//!
//! [`Transport`]: min_transport::Transport
//! [`TcpAnnounceClient`]: min_transport::TcpAnnounceClient

use min_identity::ADDRESS_LEN;
use min_packet::TAG_LEN;
use std::time::Duration;

use min_identity::PublicIdentity;
use min_packet::AnnounceVerifyError;
use min_packet::{DataPacket, DataTarget};
use min_ratchet::pq_bundle::{PqBundleError, PqBundlePartA, PqBundleWant};
use min_transport::{ClientError, IncomingPacket, TcpAnnounceClient};

use crate::link::initiator::{build_direct_link_request, complete_initiated_link};
use crate::link::state::{build_linkclose_packet, LinkRole};
use crate::pq_bundle_session::{is_pq_bundle_part_a_payload, seal_split_request};
use crate::resource_session::{is_resource_context, ResourceLinkContext};
use rand::{Rng, RngExt};
use tracing::{info, warn};

/// Reference: `RNS/Transport.py: PATHFINDER_R = 1` (number of retries; total attempts = R+1).
pub(crate) const PATHFINDER_R: u32 = 1;
/// `PATHFINDER_G = 5` s — grace period between attempts.
pub(crate) const PATHFINDER_G: Duration = Duration::from_secs(5);
/// `PATHFINDER_RW = 0.5` s — random jitter, to avoid a sync flood.
pub(crate) const PATHFINDER_RW_MS: u64 = 500;

/// Why a path-request did not give a key bound to the address.
#[derive(Debug, thiserror::Error)]
pub enum PathfinderError {
    /// The connection to the relay failed.
    #[error("transport: {0}")]
    Transport(#[from] ClientError),
    /// No announce for the target came back in time.
    #[error("path-request timeout {secs}s: no announce for {}", hex::encode(.target))]
    PathTimeout {
        /// How long the request waited, in seconds.
        secs: u64,
        /// The address whose path was requested.
        target: [u8; ADDRESS_LEN],
    },
    /// The announce that came back does not verify.
    #[error("path-response announce.verify: {0}")]
    BadAnnounce(#[from] AnnounceVerifyError),
    /// The announced key did not prove a Link in time.
    #[error("part-A bind: no LinkProof from {}", hex::encode(.0))]
    NoLinkProof([u8; ADDRESS_LEN]),
    /// The Link proof is not signed by the announced key.
    #[error("part-A bind: LinkProof is not signed by the announced key")]
    ProofNotSigned,
    /// Part A did not arrive over the Link in time.
    #[error("part-A bind: timeout waiting for part A of {}", hex::encode(.0))]
    PartATimeout([u8; ADDRESS_LEN]),
    /// The peer sent something other than part A.
    #[error("part-A bind: the peer answered with something else")]
    WrongAnswer,
    /// Part A does not parse.
    #[error("part-A bind: {0}")]
    BadPartA(PqBundleError),
    /// The address is not the hash of the announced key and part A's key.
    #[error(
        "part-A bind: address {} does not commit to the announced key: {reason}",
        hex::encode(.target)
    )]
    AddressMismatch {
        /// The address that was requested.
        target: [u8; ADDRESS_LEN],
        /// Why the address check of part A failed.
        reason: PqBundleError,
    },
}

type Result<T> = std::result::Result<T, PathfinderError>;

/// Random tag for the path request ([`TAG_LEN`] bytes). Not an address and not a hash —
/// a nonce, so it stays 16 bytes when the address is extended
/// (`Identity.get_random_hash()`).
pub(crate) fn random_tag() -> [u8; TAG_LEN] {
    let mut out = [0u8; TAG_LEN];
    rand::rng().fill_bytes(&mut out);
    out
}

/// Resolve via path request with retries (3e Task #34, G4).
///
/// Up to `PATHFINDER_R + 1 = 2` attempts. Between them, sleep `PATHFINDER_G + jitter(0..RW)`.
/// Per-attempt timeout = `per_attempt`, separately for the path request and the binding.
/// Returns the PQ-bound `PublicIdentity` of the first successful attempt, or an error
/// if all attempts are exceeded.
///
/// TASK-207: an announce proves only ownership of the signed core key, while
/// the address is a hash of the core **and** the ML-DSA key. A relay or a neighbour
/// that replays another's
/// `destination_hash` under its own key passed `verify(None)`, and `--expect-id`
/// accepted the forgery. Now the address is checked against part A of the bundle, which
/// the owner of this core key serves over the Link.
pub async fn resolve_via_path_request_with_retries(
    client: &mut TcpAnnounceClient,
    target_hash: [u8; ADDRESS_LEN],
    per_attempt: Duration,
) -> Result<PublicIdentity> {
    let mut attempt = 0;
    loop {
        let attempt_result =
            match resolve_core_via_path_request(client, target_hash, per_attempt).await {
                Ok(core) => bind_via_part_a(client, target_hash, &core, per_attempt).await,
                Err(e) => Err(e),
            };
        let e = match attempt_result {
            Ok(id) => {
                if attempt > 0 {
                    info!(attempt, "path-request succeeded after retry");
                }
                return Ok(id);
            }
            Err(e) => e,
        };
        if attempt >= PATHFINDER_R {
            warn!(attempt, error = %e, "path-request final attempt failed");
            return Err(e);
        }
        let jitter_ms = rand::rng().random_range(0..=PATHFINDER_RW_MS);
        let grace = PATHFINDER_G + Duration::from_millis(jitter_ms);
        warn!(
            attempt,
            next_retry_in_ms = grace.as_millis() as u64,
            error = %e,
            "path-request attempt failed, retrying"
        );
        tokio::time::sleep(grace).await;
        attempt += 1;
    }
}

/// Send a path request for `target_hash` and wait for an announce from a relay
/// with a match `destination_hash == target_hash`. Accepts both contexts
/// (NONE / PATH_RESPONSE) and both headers (HEADER_1 / HEADER_2) — `verify()` + the dest match
/// is the main gate.
///
/// Returns only core keys: the address is not proven by them (see
/// [`bind_via_part_a`]).
pub(crate) async fn resolve_core_via_path_request(
    client: &mut TcpAnnounceClient,
    target_hash: [u8; ADDRESS_LEN],
    timeout: Duration,
) -> Result<PublicIdentity> {
    let tag = random_tag();
    let pr = min_packet::PathRequest::new(target_hash, tag);
    info!(
        target = %hex::encode(target_hash),
        tag = %hex::encode(tag),
        timeout_s = timeout.as_secs(),
        "sending path-request",
    );
    client.send_path_request(&pr).await?;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(PathfinderError::PathTimeout {
                secs: timeout.as_secs(),
                target: target_hash,
            });
        }
        let remaining = deadline - now;
        match client.recv_packet(remaining).await? {
            Some(IncomingPacket::Announce(announce)) => {
                if announce.destination_hash != target_hash {
                    tracing::debug!(
                        got = %hex::encode(announce.destination_hash),
                        want = %hex::encode(target_hash),
                        "announce from another destination, skipping",
                    );
                    continue;
                }
                // ANNOUNCE-A5: the destination's ML-DSA key is not here (`None`), so only
                // the signature is checked, not the address. The core key is merely
                // a hint for whom to bring up a Link with; the address is bound to it by
                // part A in `bind_via_part_a` (TASK-207).
                let verified = announce.verify(None)?;
                info!(
                    is_path_response = announce.is_path_response,
                    hops = announce.hops,
                    "path-response received",
                );
                return Ok(verified);
            }
            Some(other) => {
                tracing::debug!(?other, "packet is not an announce, skipping");
            }
            None => {
                return Err(PathfinderError::PathTimeout {
                    secs: timeout.as_secs(),
                    target: target_hash,
                });
            }
        }
    }
}

/// TASK-207: bind `target` to `core` via part A of the PQ bundle.
///
/// A Link is brought up to the owner of `core` (the LinkProof is signed by its Ed25519), and
/// part A for `target` is requested over it and checked against the address: the address is
/// a hash of the core and ML-DSA keys, so a foreign key under this address
/// will not pass the check. The Link is closed in every outcome.
pub(crate) async fn bind_via_part_a(
    client: &mut TcpAnnounceClient,
    target: [u8; ADDRESS_LEN],
    core: &PublicIdentity,
    timeout: Duration,
) -> Result<PublicIdentity> {
    let deadline = tokio::time::Instant::now() + timeout;
    let built = build_direct_link_request(target, core.to_bytes());
    let link_id = built.pending.expected_link_id;
    client.send_link_request(&built.lr).await?;
    let (key, mtu) = loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(PathfinderError::NoLinkProof(target));
        }
        match client.recv_packet(remaining).await? {
            Some(IncomingPacket::LinkProof(lp)) if lp.link_id == link_id => {
                let key = complete_initiated_link(&built.pending, &lp)
                    .ok_or(PathfinderError::ProofNotSigned)?;
                break (key, crate::link::initiator::settled_mtu(&lp));
            }
            Some(_) => continue,
            None => return Err(PathfinderError::NoLinkProof(target)),
        }
    };

    let key = zeroize::Zeroizing::new(key);
    let result =
        fetch_and_verify_part_a(client, target, core, link_id, key.clone(), mtu, deadline).await;
    let close = build_linkclose_packet(link_id, &key, LinkRole::Initiator.tx_dir());
    let _ = client.send_data(&close).await;
    result
}

/// Ask for part A over an established Link and verify it against `target`.
async fn fetch_and_verify_part_a(
    client: &mut TcpAnnounceClient,
    target: [u8; ADDRESS_LEN],
    core: &PublicIdentity,
    link_id: [u8; 16],
    key: zeroize::Zeroizing<[u8; 64]>,
    mtu: u32,
    deadline: tokio::time::Instant,
) -> Result<PublicIdentity> {
    const RECV_SLICE: Duration = Duration::from_millis(250);
    let mut rctx = ResourceLinkContext::new(key.clone(), link_id, LinkRole::Initiator, mtu);
    let req = seal_split_request(
        &target,
        PqBundleWant::Verify,
        &crate::pq_bundle_session::new_pull_challenge(),
        &link_id,
        LinkRole::Initiator,
        &key,
    );
    client
        .send_data(&DataPacket::new_for_link(
            link_id,
            req,
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
        ))
        .await?;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(PathfinderError::PartATimeout(target));
        }
        let sends = match client.recv_packet(remaining.min(RECV_SLICE)).await? {
            Some(IncomingPacket::Data(d))
                if d.target == DataTarget::Link(link_id) && is_resource_context(d.context) =>
            {
                let out = rctx.on_link_packet(d.context, &d.encrypted_token, unix_now_f64());
                if let Some(raw) = out.completed_lxmf {
                    if !is_pq_bundle_part_a_payload(&raw) {
                        return Err(PathfinderError::WrongAnswer);
                    }
                    let part_a =
                        PqBundlePartA::from_bytes(&raw).map_err(PathfinderError::BadPartA)?;
                    return part_a
                        .verify(&target, core)
                        .map_err(|reason| PathfinderError::AddressMismatch { target, reason });
                }
                out.sends
            }
            Some(_) => continue,
            None => rctx.tick(unix_now_f64()).sends,
        };
        for (ctx, payload) in sends {
            client
                .send_data(&DataPacket::new_for_link(link_id, payload, ctx))
                .await?;
        }
    }
}

/// Resource timers run on wall-clock seconds, like the node loop's driver.
fn unix_now_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
