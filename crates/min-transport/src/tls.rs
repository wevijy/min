// SPDX-License-Identifier: Apache-2.0
//! OpenSSL half of profile `t1`: the node's TLS listener and the
//! desktop client engine. Built with the `tls` feature only.
//!
//! The node answers TLS like a web server: a certificate of its own (the
//! link's `k` pins its key), then the first bytes inside decide. An `n1`
//! hello that opens makes a peer; anything else — an HTTP request, garbage,
//! a replayed hello — gets what nginx would say, not silence: under TLS a
//! server that reads and never answers is the odd one out (§3.11.7 (d)).
//!
//! Both sides end the handshake on [`PQ_TLS_GROUP`] or not at all
//! (TASK-769). A client that agreed on a classic group is not a peer even
//! with a valid hello — it is answered as a web server, so an active probe
//! offering X25519 alone still sees plain HTTPS.

use std::ffi::{c_char, c_void, CStr};
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::Arc;

use min_crypto::obfs::{Session, CLIENT_HELLO_LEN};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    select_next_proto, AlpnError, ErrorCode, HandshakeError, MidHandshakeSslStream, Ssl,
    SslAcceptor, SslConnector, SslMethod, SslRef, SslStream as SyncSslStream, SslVerifyMode,
};
use openssl::x509::{X509NameBuilder, X509};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use tracing::debug;

use crate::http_decoy;
use crate::obfs::{discard, hold_in_silence, ServerObfs, HANDSHAKE_TIMEOUT, PIN_LEN};
use crate::tls_client::{spki_pin, TlsConnector, TlsEngine, PQ_TLS_GROUP};

/// Validity of a generated certificate, days. The pin, not the dates, is
/// what the client checks; ten years is what self-signed server
/// certificates are commonly made with.
const CERT_DAYS: u32 = 3650;
/// ALPN the node agrees to: a plain HTTP/1.1 server. An `h2`-only client
/// gets no ALPN, as from a server without HTTP/2.
const SERVER_ALPN: &[u8] = b"\x08http/1.1";
/// Groups both sides offer, in OpenSSL 3.5+ tuple syntax: OpenSSL's own
/// default list (`TLS_DEFAULT_GROUP_LIST`, `ssl/t1_lib.c`) without the `?`
/// that lets it skip a group it does not know. The ClientHello stays the
/// stock OpenSSL one — key shares for [`PQ_TLS_GROUP`] and X25519 — and the
/// server prefers the first tuple; an OpenSSL older than 3.5 fails here,
/// at setup, instead of quietly agreeing on X25519.
const OPENSSL_GROUPS: &str =
    "*X25519MLKEM768 / *X25519:secp256r1 / X448:secp384r1:secp521r1 / ffdhe2048:ffdhe3072";

// `SSL_get0_group_name` (OpenSSL 3.2+). `openssl` 0.10 has no safe wrapper,
// and naming `openssl-sys` directly would change `Cargo.lock`; libssl is
// linked through `openssl` already.
extern "C" {
    fn SSL_get0_group_name(ssl: *mut c_void) -> *const c_char;
}

/// The key-agreement group `ssl` ended its handshake on, by OpenSSL's name
/// for it; `None` before the handshake is done.
pub fn negotiated_group(ssl: &SslRef) -> Option<&str> {
    // TASK-769: one of the few `unsafe` sites, named per the workspace
    // `unsafe_code` lint. `&SslRef` is a borrowed `SSL*` (foreign-types:
    // `ForeignTypeRef::as_ptr` is this same cast), alive for the borrow.
    // The name is OpenSSL's static group-table string or NULL.
    #[allow(unsafe_code)]
    let name = unsafe {
        let name = SSL_get0_group_name(ssl as *const SslRef as *mut c_void);
        if name.is_null() {
            return None;
        }
        CStr::from_ptr(name)
    };
    name.to_str().ok()
}

/// A TLS setup that cannot be built or loaded.
#[derive(Debug, thiserror::Error)]
#[error("TLS: {0}")]
pub struct TlsError(#[from] ErrorStack);

/// The node's TLS key and self-signed certificate.
pub struct TlsIdentity {
    key: PKey<Private>,
    cert: X509,
}

impl TlsIdentity {
    /// A new P-256 key with a self-signed certificate for `common_name`.
    pub fn generate(common_name: &str) -> Result<Self, TlsError> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_nid(Nid::COMMONNAME, common_name)?;
        let name = name.build();
        let mut serial = BigNum::new()?;
        serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let serial = serial.to_asn1_integer()?;
        let not_before = Asn1Time::days_from_now(0)?;
        let not_after = Asn1Time::days_from_now(CERT_DAYS)?;
        cert.set_serial_number(&serial)?;
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_not_before(&not_before)?;
        cert.set_not_after(&not_after)?;
        cert.set_pubkey(&key)?;
        cert.sign(&key, MessageDigest::sha256())?;
        Ok(Self {
            key,
            cert: cert.build(),
        })
    }

    /// Key and certificate as one PEM text. Keep it like an identity file
    /// (mode 0600).
    pub fn to_pem(&self) -> Result<String, TlsError> {
        let mut pem = self.key.private_key_to_pem_pkcs8()?;
        pem.extend(self.cert.to_pem()?);
        Ok(String::from_utf8_lossy(&pem).into_owned())
    }

    /// Load what [`Self::to_pem`] wrote — or an operator's own key and
    /// certificate in one PEM file.
    pub fn from_pem(pem: &str) -> Result<Self, TlsError> {
        Ok(Self {
            key: PKey::private_key_from_pem(pem.as_bytes())?,
            cert: X509::from_pem(pem.as_bytes())?,
        })
    }

    /// The link's `k`: SHA-256 of the certificate's SubjectPublicKeyInfo.
    pub fn pin(&self) -> Result<[u8; PIN_LEN], TlsError> {
        Ok(spki_pin(&self.cert.public_key()?.public_key_to_der()?))
    }

    /// [`Self::pin`] as the lowercase hex the link carries.
    pub fn pin_hex(&self) -> Result<String, TlsError> {
        Ok(self.pin()?.iter().map(|b| format!("{b:02x}")).collect())
    }
}

impl ServerObfs {
    /// Serve `t1`: the same `n1` node, inside TLS with `identity`.
    pub fn with_tls(mut self, identity: &TlsIdentity) -> Result<Self, TlsError> {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
        acceptor.set_private_key(&identity.key)?;
        acceptor.set_certificate(&identity.cert)?;
        acceptor.check_private_key()?;
        acceptor.set_groups_list(OPENSSL_GROUPS)?;
        acceptor.set_alpn_select_callback(|_, client| {
            select_next_proto(SERVER_ALPN, client).ok_or(AlpnError::NOACK)
        });
        self.tls = Some(Arc::new(acceptor.build()));
        Ok(self)
    }
}

/// Read until a whole `n1` hello is in, or an HTTP head ends first. Never
/// reads past the hello: its padding and the records after it are not ours
/// to take here.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S, head: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = [0u8; CLIENT_HELLO_LEN];
    while head.len() < CLIENT_HELLO_LEN && !http_decoy::has_head_end(head) {
        let n = stream
            .read(&mut chunk[..CLIENT_HELLO_LEN - head.len()])
            .await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

/// Run TLS and the `n1` handshake inside it on an accepted connection.
/// `None` — not a peer; the connection is already answered as a web server
/// would, or closed.
pub(crate) async fn server_handshake_tls(
    stream: TcpStream,
    obfs: &ServerObfs,
) -> Option<(SslStream<TcpStream>, Session)> {
    let acceptor = obfs.tls.clone()?;
    let peer = stream.peer_addr().ok();
    let Some(slot) = obfs.handshake_slot(peer) else {
        hold_in_silence(stream, obfs, "no handshake slot");
        return None;
    };
    let mut tls = SslStream::new(Ssl::new(acceptor.context()).ok()?, stream).ok()?;
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut tls).accept()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            debug!(?peer, error = %e, "TLS handshake failed");
            return None;
        }
        Err(_) => return None,
    }
    let group = negotiated_group(tls.ssl()).unwrap_or("unknown").to_owned();
    let mut head = Vec::with_capacity(CLIENT_HELLO_LEN);
    let read = tokio::time::timeout(http_decoy::HEADER_TIMEOUT, read_head(&mut tls, &mut head));
    if !matches!(read.await, Ok(Ok(()))) {
        // Silence and EOF are closed, as nginx closes a client that sent
        // no request in time.
        return None;
    }
    drop(slot);
    let refused = match <&[u8; CLIENT_HELLO_LEN]>::try_from(head.as_slice()) {
        // Checked before the hello, so a classic client never spends a
        // replay-cache entry or learns whether its hello would open.
        Ok(_) if group != PQ_TLS_GROUP => "classic TLS key agreement",
        Ok(hello) => match obfs.check_hello(hello) {
            Ok(accepted) => {
                let reply = async {
                    discard(&mut tls, accepted.client_pad).await?;
                    tls.write_all(&accepted.reply).await
                };
                return match tokio::time::timeout(HANDSHAKE_TIMEOUT, reply).await {
                    Ok(Ok(())) => Some((tls, accepted.session)),
                    _ => None,
                };
            }
            Err(reason) => reason,
        },
        Err(_) => "HTTP request",
    };
    let sink = obfs.sinks.clone().try_acquire_owned().ok()?;
    debug!(
        ?peer,
        reason = refused,
        %group,
        "t1: not our hello, answering as a web server"
    );
    tokio::spawn(async move {
        http_decoy::serve(tls, head).await;
        drop(sink);
    });
    None
}

/// In-memory socket under a sans-io OpenSSL client: reads what the driver
/// fed in, collects what OpenSSL writes.
#[derive(Debug, Default)]
struct MemIo {
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
}

impl Read for MemIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.incoming.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.incoming.len());
        buf[..n].copy_from_slice(&self.incoming[..n]);
        self.incoming.drain(..n);
        Ok(n)
    }
}

impl Write for MemIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.outgoing.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum EngineState {
    Handshaking(MidHandshakeSslStream<MemIo>),
    Open(SyncSslStream<MemIo>),
    Failed,
}

/// The desktop [`TlsEngine`]: OpenSSL over [`MemIo`].
struct OpensslEngine(EngineState);

fn tls_failure(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("TLS: {e}"))
}

impl OpensslEngine {
    fn io(&mut self) -> Option<&mut MemIo> {
        match &mut self.0 {
            EngineState::Handshaking(s) => Some(s.get_mut()),
            EngineState::Open(s) => Some(s.get_mut()),
            EngineState::Failed => None,
        }
    }

    fn step(
        &mut self,
        result: Result<SyncSslStream<MemIo>, HandshakeError<MemIo>>,
    ) -> io::Result<()> {
        self.0 = match result {
            Ok(s) => EngineState::Open(s),
            Err(HandshakeError::WouldBlock(s)) => EngineState::Handshaking(s),
            Err(e) => {
                self.0 = EngineState::Failed;
                return Err(tls_failure(e));
            }
        };
        Ok(())
    }
}

impl TlsEngine for OpensslEngine {
    fn take_outgoing(&mut self) -> io::Result<Vec<u8>> {
        let io = self.io().ok_or_else(|| tls_failure("engine failed"))?;
        Ok(std::mem::take(&mut io.outgoing))
    }

    fn read_tls(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        self.io()
            .ok_or_else(|| tls_failure("engine failed"))?
            .incoming
            .extend_from_slice(data);
        if let EngineState::Handshaking(_) = self.0 {
            let EngineState::Handshaking(mid) = std::mem::replace(&mut self.0, EngineState::Failed)
            else {
                unreachable!("matched above");
            };
            self.step(mid.handshake())?;
        }
        let EngineState::Open(stream) = &mut self.0 else {
            return Ok(Vec::new());
        };
        let mut plain = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stream.ssl_read(&mut buf) {
                Ok(0) => return Ok(plain),
                Ok(n) => plain.extend_from_slice(&buf[..n]),
                Err(e) if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::ZERO_RETURN) => {
                    return Ok(plain)
                }
                Err(e) => return Err(tls_failure(e)),
            }
        }
    }

    fn write_plain(&mut self, mut data: &[u8]) -> io::Result<()> {
        let EngineState::Open(stream) = &mut self.0 else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        while !data.is_empty() {
            let n = stream.ssl_write(data).map_err(tls_failure)?;
            data = &data[n..];
        }
        Ok(())
    }

    fn is_handshaking(&self) -> bool {
        matches!(self.0, EngineState::Handshaking(_))
    }

    fn peer_spki_der(&self) -> Option<Vec<u8>> {
        let EngineState::Open(stream) = &self.0 else {
            return None;
        };
        stream
            .ssl()
            .peer_certificate()?
            .public_key()
            .ok()?
            .public_key_to_der()
            .ok()
    }

    fn negotiated_group(&self) -> Option<String> {
        let EngineState::Open(stream) = &self.0 else {
            return None;
        };
        negotiated_group(stream.ssl()).map(str::to_owned)
    }
}

/// The desktop TLS stack: OpenSSL client engines. The chain is not
/// verified — the pin is the check ([`crate::tls_client`]).
pub struct OpensslConnector(SslConnector);

impl OpensslConnector {
    /// A connector with OpenSSL's client defaults, the group list written
    /// out ([`OPENSSL_GROUPS`]).
    pub fn new() -> Result<Self, TlsError> {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_groups_list(OPENSSL_GROUPS)?;
        Ok(Self(builder.build()))
    }
}

impl TlsConnector for OpensslConnector {
    fn engine(&self, sni: Option<&str>) -> io::Result<Box<dyn TlsEngine>> {
        let ssl = self
            .0
            .configure()
            .map_err(tls_failure)?
            .use_server_name_indication(sni.is_some())
            .verify_hostname(false)
            .into_ssl(sni.unwrap_or_default())
            .map_err(tls_failure)?;
        let mut engine = OpensslEngine(EngineState::Failed);
        engine.step(ssl.connect(MemIo::default()))?;
        Ok(Box::new(engine))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The written-out list leads with the one group `t1` accepts, as a
    /// key-share tuple — the two constants cannot drift apart unseen.
    #[test]
    fn the_group_list_leads_with_the_pq_group() {
        assert!(OPENSSL_GROUPS.starts_with(&format!("*{PQ_TLS_GROUP} / ")));
    }
}
