// SPDX-License-Identifier: Apache-2.0
//! Puts a Min node on a person's server over SSH (TASK-877,
//! `plans/node-install-from-app.md`).
//!
//! Two connections: [`server_key`] learns the server's host key and sends
//! nothing of the person's; [`install`] demands that very key, logs in, sends
//! our `deploy/install.sh` down the channel and reads its machine lines.
//!
//! The server is not trusted: it may have been taken over before the person
//! rented it. Nothing it says is shown or logged — only values from our own
//! lists, numbers, the fingerprint and a checked link leave this crate, and an
//! error is a kind without words.

mod error;
mod protocol;
mod remote;
mod request;
mod session;

pub use error::ProvisionError;
pub use protocol::{Advice, Installed, PackageManager, Step, Topic};
pub use request::{InstallRequest, Language, Limits, Login, Release, Role, Secret, Server};
pub use session::ServerKey;

use tokio_util::sync::CancellationToken;

/// Learn the server's host key and the key exchange it agrees to. No login
/// and no password are sent.
pub async fn server_key(server: &Server) -> Result<ServerKey, ProvisionError> {
    let session = session::Session::open(server, None).await?;
    let key = session.key().clone();
    session.close().await;
    Ok(key)
}

/// Install a node, or take the link of the one already there. `on_step` hears
/// each step; `cancel` closes the connection at once.
///
/// The installer on the server goes on to its end when the connection is gone,
/// so after a cut or a cancel the same call gives the link of the node.
pub async fn install(
    request: InstallRequest,
    on_step: impl Fn(Step) + Send + Sync,
    cancel: CancellationToken,
) -> Result<Installed, ProvisionError> {
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => Err(ProvisionError::Cancelled),
        result = remote::run(request, &on_step) => result,
    };
    match &result {
        Ok(done) => tracing::info!(already = done.already, "node installed over SSH"),
        Err(kind) => tracing::warn!(?kind, "node not installed over SSH"),
    }
    result
}
