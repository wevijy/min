// SPDX-License-Identifier: Apache-2.0
//! The platform TLS stack behind profile `t1`: Android implements
//! these traits over Conscrypt's `SSLEngine`, iOS will over
//! Network.framework. They mirror
//! [`min_transport::TlsEngine`] / [`min_transport::TlsConnector`]; the
//! adapters here only translate calls, so the socket, the pin check and the
//! `n1` layer stay in Rust.

use std::io;
use std::sync::Arc;

/// A failure inside the platform TLS stack.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum TlsEngineError {
    /// The platform TLS call failed; the message carries the platform's
    /// reason. Also raised when the foreign implementation throws an
    /// unexpected exception.
    #[error("TLS engine: {0}")]
    Failed(String),
}

impl From<uniffi::UnexpectedUniFFICallbackError> for TlsEngineError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed(e.reason)
    }
}

/// One client TLS connection of the platform, driven as a byte machine; see
/// [`min_transport::TlsEngine`] for the contract of each call.
#[uniffi::export(with_foreign)]
pub trait PlatformTlsEngine: Send + Sync {
    /// Bytes waiting to go to the network.
    fn take_outgoing(&self) -> Result<Vec<u8>, TlsEngineError>;
    /// Bytes read from the network; returns the plaintext they completed.
    fn read_tls(&self, data: Vec<u8>) -> Result<Vec<u8>, TlsEngineError>;
    /// Application plaintext to encrypt.
    fn write_plain(&self, data: Vec<u8>) -> Result<(), TlsEngineError>;
    /// Whether the handshake is still running.
    fn is_handshaking(&self) -> bool;
    /// DER SubjectPublicKeyInfo of the node's certificate, after the handshake.
    fn peer_spki_der(&self) -> Option<Vec<u8>>;
    /// Name of the key-agreement group the handshake ended on
    /// (`X25519MLKEM768` is the only one the core accepts), after the
    /// handshake; `None` when the stack cannot tell.
    fn negotiated_group(&self) -> Option<String>;
}

/// The platform TLS stack: one [`PlatformTlsEngine`] per connection. It must
/// not verify the certificate chain — the pin `k` is the check.
#[uniffi::export(with_foreign)]
pub trait PlatformTlsConnector: Send + Sync {
    /// A fresh client engine; `sni` is the server name to send, if any.
    fn engine(&self, sni: Option<String>) -> Result<Arc<dyn PlatformTlsEngine>, TlsEngineError>;
}

/// Install the platform TLS stack for every `t1` connect. Until it is
/// installed a `t1` server is skipped, never reached in the clear.
#[uniffi::export]
pub fn install_platform_tls(connector: Arc<dyn PlatformTlsConnector>) {
    min_transport::install_tls_connector(Arc::new(Connector(connector)));
}

fn to_io(e: TlsEngineError) -> io::Error {
    io::Error::other(e.to_string())
}

struct Connector(Arc<dyn PlatformTlsConnector>);

impl min_transport::TlsConnector for Connector {
    fn engine(&self, sni: Option<&str>) -> io::Result<Box<dyn min_transport::TlsEngine>> {
        let engine = self.0.engine(sni.map(str::to_owned)).map_err(to_io)?;
        Ok(Box::new(Engine(engine)))
    }
}

struct Engine(Arc<dyn PlatformTlsEngine>);

impl min_transport::TlsEngine for Engine {
    fn take_outgoing(&mut self) -> io::Result<Vec<u8>> {
        self.0.take_outgoing().map_err(to_io)
    }

    fn read_tls(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        self.0.read_tls(data.to_vec()).map_err(to_io)
    }

    fn write_plain(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_plain(data.to_vec()).map_err(to_io)
    }

    fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }

    fn peer_spki_der(&self) -> Option<Vec<u8>> {
        self.0.peer_spki_der()
    }

    fn negotiated_group(&self) -> Option<String> {
        self.0.negotiated_group()
    }
}
