// SPDX-License-Identifier: Apache-2.0
//! Client TLS layer of profile `t1` (design
//! `NET-RENDEZVOUS`).
//!
//! The TLS stack is not ours: on Android it is Conscrypt, on iOS it will be
//! Network.framework, on the desktop OpenSSL. Each one is reached through a
//! sans-io [`TlsEngine`] — bytes in, bytes out — so the platform only
//! encrypts, and the socket, the pin check and everything above stay here.
//! The platform installs its [`TlsConnector`] once with
//! [`install_tls_connector`]; a `t1` connect without one fails closed.
//!
//! The pin `k` is checked after the handshake and before any byte of `n1`
//! goes out, so a node with another certificate learns nothing past the
//! ClientHello. So is the key agreement (TASK-769): the handshake must end
//! on [`PQ_TLS_GROUP`], or a recording of today's traffic opens the wrapper
//! once X25519 falls, and with it the frame headers inside.

use std::io;
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tracing::{debug, trace};

use crate::obfs::{TlsTarget, CLOSE_LINGER, HANDSHAKE_TIMEOUT, PIN_LEN, PUMP_BUFFER, READ_CHUNK};

/// The key agreement a `t1` handshake must end on: the hybrid X25519 +
/// ML-KEM-768 group, under the name both OpenSSL and BoringSSL (Conscrypt)
/// report for it. ML-KEM-768 and not 1024: this is the hybrid browsers send,
/// so the wrapper looks like their traffic; the content inside is under
/// X25519 ∧ ML-KEM-1024 anyway.
pub const PQ_TLS_GROUP: &str = "X25519MLKEM768";

/// One TLS client connection of a platform stack, driven as a byte machine.
/// No call blocks on the network: the driver moves bytes between the engine
/// and the socket.
pub trait TlsEngine: Send {
    /// Bytes waiting to go to the network: the ClientHello right after
    /// creation, later handshake messages and encrypted application data.
    fn take_outgoing(&mut self) -> io::Result<Vec<u8>>;
    /// Bytes read from the network. Returns the application plaintext they
    /// completed, empty during the handshake.
    fn read_tls(&mut self, data: &[u8]) -> io::Result<Vec<u8>>;
    /// Encrypt application plaintext; the result goes out with the next
    /// [`Self::take_outgoing`].
    fn write_plain(&mut self, data: &[u8]) -> io::Result<()>;
    /// Whether the handshake is still running.
    fn is_handshaking(&self) -> bool;
    /// DER SubjectPublicKeyInfo of the node's certificate, once the
    /// handshake is done.
    fn peer_spki_der(&self) -> Option<Vec<u8>>;
    /// Name of the key-agreement group the handshake ended on, as the
    /// stack reports it (`X25519MLKEM768`, `X25519`, …); `None` before the
    /// handshake is done or when the stack cannot tell.
    fn negotiated_group(&self) -> Option<String>;
}

/// A platform TLS stack: makes one [`TlsEngine`] per connection. The engine
/// must not verify the certificate chain — a node on a bare IP has no chain
/// to verify; the pin is the check.
pub trait TlsConnector: Send + Sync {
    /// A fresh client engine; `sni` is the server name to send, if any.
    fn engine(&self, sni: Option<&str>) -> io::Result<Box<dyn TlsEngine>>;
}

static CONNECTOR: RwLock<Option<Arc<dyn TlsConnector>>> = RwLock::new(None);

/// Install the platform TLS stack used by every `t1` connect. A later call
/// replaces the earlier one.
pub fn install_tls_connector(connector: Arc<dyn TlsConnector>) {
    *CONNECTOR.write().unwrap_or_else(|p| p.into_inner()) = Some(connector);
}

fn installed_connector() -> io::Result<Arc<dyn TlsConnector>> {
    CONNECTOR
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no TLS stack installed"))
}

/// SHA-256 of a DER SubjectPublicKeyInfo — the value of `k`.
pub fn spki_pin(spki_der: &[u8]) -> [u8; PIN_LEN] {
    Sha256::digest(spki_der).into()
}

async fn flush(
    engine: &mut dyn TlsEngine,
    tcp: &mut (impl AsyncWriteExt + Unpin),
) -> io::Result<()> {
    let out = engine.take_outgoing()?;
    if !out.is_empty() {
        tcp.write_all(&out).await?;
    }
    Ok(())
}

/// Run the TLS handshake on `tcp`, check the pin and return the plaintext
/// side as a pipe; a pump task moves bytes until either side ends.
pub(crate) async fn tls_connect(
    mut tcp: TcpStream,
    target: &TlsTarget,
) -> io::Result<DuplexStream> {
    let mut engine = installed_connector()?.engine(target.sni.as_deref())?;
    let mut early = Vec::new();
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut chunk = vec![0u8; READ_CHUNK];
        loop {
            flush(engine.as_mut(), &mut tcp).await?;
            if !engine.is_handshaking() {
                return Ok::<(), io::Error>(());
            }
            let n = tcp.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            early.extend(engine.read_tls(&chunk[..n])?);
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;

    // Before the pin and before `n1`: a classic group is refused whatever
    // the certificate, and the node learns nothing past the handshake.
    let group = engine.negotiated_group();
    if group.as_deref() != Some(PQ_TLS_GROUP) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "TLS key agreement {} is not {PQ_TLS_GROUP}",
                group.as_deref().unwrap_or("unknown")
            ),
        ));
    }

    if let Some(pin) = target.pin {
        let spki = engine
            .peer_spki_der()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no peer certificate"))?;
        if spki_pin(&spki) != pin {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "node certificate does not match the link's pin",
            ));
        }
    }

    let (app, pump_end) = tokio::io::duplex(PUMP_BUFFER);
    tokio::spawn(async move {
        let peer = tcp.peer_addr().ok();
        match pump(tcp, engine, pump_end, early).await {
            Ok(()) => trace!(?peer, "TLS pump ended"),
            Err(e) => debug!(?peer, error = %e, "TLS pump ended"),
        }
    });
    Ok(app)
}

async fn pump(
    tcp: TcpStream,
    mut engine: Box<dyn TlsEngine>,
    pipe: DuplexStream,
    early: Vec<u8>,
) -> io::Result<()> {
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();
    let (mut pipe_rx, mut pipe_tx) = tokio::io::split(pipe);
    pipe_tx.write_all(&early).await?;
    let mut net = vec![0u8; READ_CHUNK];
    let mut plain = vec![0u8; READ_CHUNK];
    loop {
        tokio::select! {
            read = tcp_rx.read(&mut net) => {
                let n = read?;
                if n == 0 {
                    return Ok(());
                }
                let data = engine.read_tls(&net[..n])?;
                pipe_tx.write_all(&data).await?;
                flush(engine.as_mut(), &mut tcp_tx).await?;
            }
            read = pipe_rx.read(&mut plain) => {
                let n = read?;
                if n == 0 {
                    // Same close as the `n1` pump: half-close, then let the
                    // peer's close end it, within a bound.
                    tcp_tx.shutdown().await?;
                    let _ = tokio::time::timeout(CLOSE_LINGER, async {
                        while matches!(tcp_rx.read(&mut net).await, Ok(n) if n > 0) {}
                    })
                    .await;
                    return Ok(());
                }
                engine.write_plain(&plain[..n])?;
                flush(engine.as_mut(), &mut tcp_tx).await?;
            }
        }
    }
}
