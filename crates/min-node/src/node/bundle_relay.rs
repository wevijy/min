// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.0 step 4в: the storage node's side of the bundle relay — a
//! client's push taken off its sync Link. The rules live in
//! [`crate::bundle_relay`]; here only what the Link proved is fed to them.

use super::*;

/// Take a completed Resource `raw` (a cache answer by shape) as the push of
/// the client the Link proved. `Some(raw)` hands it back to the normal path:
/// this node keeps no pushes, the Link is not a client's sync Link, or the
/// bundle is not the proved client's.
pub(super) fn take_push(
    link_id: [u8; 16],
    raw: Vec<u8>,
    propagation: bool,
    now_s: u64,
    state: &mut NodeLoopState,
) -> Option<Vec<u8>> {
    let on_sync_link = state.link_registry.get(&link_id).map(|s| s.target_kind)
        == Some(link_state::LinkTargetKind::Propagation);
    if !propagation || !on_sync_link {
        return Some(raw);
    }
    let Some(client) = state
        .link_registry
        .verified_peer(&link_id)
        .map(|peer| peer.address)
    else {
        return Some(raw);
    };
    match crate::bundle_relay::take_client_push(&raw, &client, &state.store, now_s) {
        Ok(put) => {
            info!(
                client = %hex::encode(client),
                ?put,
                "TASK-170: client's bundle taken from its sync Link"
            );
            None
        }
        Err(
            crate::bundle_relay::PushRefused::Parse(_)
            | crate::bundle_relay::PushRefused::Verify(_),
        ) => Some(raw),
        Err(e) => {
            warn!(client = %hex::encode(client), error = %e, "TASK-170: client's bundle push refused");
            None
        }
    }
}
