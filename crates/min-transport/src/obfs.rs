// SPDX-License-Identifier: Apache-2.0
//! Obfuscation profile `n1` over TCP (design
//! `NET-RENDEZVOUS`): the async half of `min_crypto::obfs`.
//!
//! A wrapped connection is a TCP stream carrying records, and the HDLC
//! handlers never see it. After the handshake, [`spawn_pump`] bridges the
//! socket to one end of an in-memory duplex pipe, and the ordinary handler
//! runs on the other end — so framing, IFAC, fairness and idle timeouts stay
//! exactly as they are on a plain connection.
//!
//! The link carries the profile as `w=n1.<pub>.<hp>.<rp>.<j>.<c>`: the
//! node's static public key and four ranges `lo-hi` —
//! - `hp` — hello padding,
//! - `rp` — record padding,
//! - `j` — junk records at the start of each direction,
//! - `c` — seconds between cover records.
//!
//! The ranges only shape what the *sender* emits; a receiver reads every
//! length from inside the boxes, so both sides use the ranges of the link and
//! a node can change them only by issuing a new link.
//!
//! Profile `t1` carries the same fields as `w=t1.<pub>.<hp>.<rp>.<j>.<c>`
//! and runs `n1` inside TLS ([`crate::tls_client`], `crate::tls`); the
//! link's `k` is then the SPKI pin of the node's certificate.
//!
//! Bare `n1` — the profile without TLS — is switched off (TASK-768, our
//! decision 2026-12-15): a stream that looks random from its first byte is
//! blocked as a class, and its handshake is classical. A node issues only
//! `t1` links ([`ServerObfs::link_value`]) and a client refuses a bare `n1`
//! one ([`ClientObfs::parse`]); `n1` inside `t1` is unchanged. The bare
//! profile's code stays for its rework, reachable only by the
//! `*_bare_n1*` calls no link a person gives goes through.
//!
//! A hello that does not open — a probe, a replay, a client with an old key —
//! gets silence under `n1`: the node neither answers nor closes at once, it reads and
//! drops bytes for a random while. Answering with an error or an immediate
//! close would itself be the signature this profile removes.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_crypto::obfs::{
    self as crypto, pick, AcceptedHello, ObfsError, Opener, Record, Sealer, Session, StaticKey,
    CLIENT_HELLO_LEN, KEY_LEN, MAX_HELLO_PAD, MAX_RECORD_DATA, MAX_RECORD_PAD, SERVER_HELLO_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, trace};

/// Profile name as the link writes it.
pub const PROFILE_N1: &str = "n1";
/// Profile `n1` inside TLS.
pub const PROFILE_T1: &str = "t1";
/// Length of the SPKI pin `k`, bytes (SHA-256).
pub const PIN_LEN: usize = 32;
/// Most junk records a link may ask for at the start of a direction.
pub const MAX_JUNK_RECORDS: usize = 8;
/// Shortest cover-record interval a link may ask for, seconds.
pub const MIN_COVER_SECS: usize = 10;
/// Longest cover-record interval a link may ask for, seconds.
pub const MAX_COVER_SECS: usize = 3600;

/// Longest the handshake may take on either side before the attempt is
/// abandoned.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// How far the client clock may stray from the node's.
pub const CLOCK_WINDOW_SECS: u64 = 600;
/// How long a hello nonce is remembered; twice the clock window, so a replay
/// is either remembered or out of the window.
const REPLAY_MEMORY_SECS: u64 = 2 * CLOCK_WINDOW_SECS;
/// Ceiling of the replay cache; past it the oldest nonce goes first.
const REPLAY_CACHE_CAP: usize = 65_536;
/// Handshakes a node runs at once; one more is held in silence.
pub const MAX_PENDING_HANDSHAKES: usize = 256;
/// Handshakes one address (an IPv4 host, an IPv6 /64) runs at once, so one
/// address cannot take every slot (TASK-203); one more is held in silence.
pub const MAX_PENDING_HANDSHAKES_PER_IP: usize = 8;
/// Refused hellos a node holds in silence at once; one more is closed.
pub const MAX_SILENT_SINKS: usize = 256;
/// Bounds of the silence a refused hello gets, seconds.
const SINK_HOLD_SECS: (usize, usize) = (60, 300);
/// Buffer of each direction of the pipe between pump and handler.
pub(crate) const PUMP_BUFFER: usize = 64 * 1024;
/// How long a pump waits for the peer's close after passing on the
/// handler's.
pub(crate) const CLOSE_LINGER: Duration = Duration::from_secs(30);
pub(crate) const READ_CHUNK: usize = 8192;

/// A `w` value that cannot be used. The connection is never made in the
/// clear instead: an unknown or broken profile fails closed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WrapperError {
    /// A profile this build does not know.
    #[error("unknown wrapper profile {0:?}")]
    UnknownProfile(String),
    /// The value does not follow `<profile>.<pub>.<hp>.<rp>.<j>.<c>`.
    #[error("malformed wrapper value: {0}")]
    Malformed(&'static str),
    /// Bare `n1`, switched off (TASK-768).
    #[error(
        "wrapper profile \"n1\" without TLS is switched off: traffic that looks random \
         from its first byte is blocked as a class; ask the node for a \"t1\" link"
    )]
    BareN1Off,
}

/// Sender-side shape of wrapped traffic: four ranges from the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObfsParams {
    /// Hello padding, bytes.
    pub hello_pad: (usize, usize),
    /// Padding of each record, bytes.
    pub record_pad: (usize, usize),
    /// Junk records sent first.
    pub junk: (usize, usize),
    /// Seconds between cover records.
    pub cover_secs: (usize, usize),
}

impl ObfsParams {
    /// Fresh random ranges for a new link. Each node gets its own, so nodes
    /// do not share one traffic shape.
    pub fn random() -> Self {
        let hp = pick(16, 128);
        let rp = pick(0, 32);
        let j = pick(0, 2);
        let c = pick(15, 60);
        Self {
            hello_pad: (hp, (hp + pick(64, 512)).min(MAX_HELLO_PAD)),
            record_pad: (rp, rp + pick(32, 256)),
            junk: (j, (j + pick(1, 4)).min(MAX_JUNK_RECORDS)),
            cover_secs: (c, c + pick(30, 240)),
        }
    }

    fn validate(&self) -> Result<(), WrapperError> {
        let ordered = |r: (usize, usize)| r.0 <= r.1;
        if ![self.hello_pad, self.record_pad, self.junk, self.cover_secs]
            .into_iter()
            .all(ordered)
        {
            return Err(WrapperError::Malformed("range with lo above hi"));
        }
        if self.hello_pad.1 > MAX_HELLO_PAD {
            return Err(WrapperError::Malformed("hello padding above the ceiling"));
        }
        if self.record_pad.1 > MAX_RECORD_PAD {
            return Err(WrapperError::Malformed("record padding above the ceiling"));
        }
        if self.junk.1 > MAX_JUNK_RECORDS {
            return Err(WrapperError::Malformed("too many junk records"));
        }
        if self.cover_secs.0 < MIN_COVER_SECS || self.cover_secs.1 > MAX_COVER_SECS {
            return Err(WrapperError::Malformed("cover interval out of range"));
        }
        Ok(())
    }
}

fn parse_range(field: &str) -> Result<(usize, usize), WrapperError> {
    let (lo, hi) = field
        .split_once('-')
        .ok_or(WrapperError::Malformed("range without '-'"))?;
    let num = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(WrapperError::Malformed("range bound is not a number"));
        }
        s.parse::<usize>()
            .map_err(|_| WrapperError::Malformed("range bound is not a number"))
    };
    Ok((num(lo)?, num(hi)?))
}

fn parse_key(field: &str) -> Result<[u8; KEY_LEN], WrapperError> {
    parse_hex32(field)
}

fn parse_hex32(field: &str) -> Result<[u8; 32], WrapperError> {
    let bytes = field.as_bytes();
    if bytes.len() != 64 {
        return Err(WrapperError::Malformed("key is not 64 hex digits"));
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(WrapperError::Malformed("key is not lowercase hex")),
    };
    let mut key = [0u8; 32];
    for (i, out) in key.iter_mut().enumerate() {
        *out = digit(bytes[2 * i])? << 4 | digit(bytes[2 * i + 1])?;
    }
    Ok(key)
}

/// The TLS side of a `t1` link: the pin `k` and the server name `s`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsTarget {
    /// SHA-256 of the node certificate's SubjectPublicKeyInfo. Without it the
    /// TLS layer is unverified, and only `n1` inside proves the node.
    pub pin: Option<[u8; PIN_LEN]>,
    /// SNI to send; none for a bare-IP node.
    pub sni: Option<String>,
}

/// The client side of a wrapped link: whom to expect and how to shape.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientObfs {
    server_pub: [u8; KEY_LEN],
    params: ObfsParams,
    tls: Option<TlsTarget>,
}

impl fmt::Debug for ClientObfs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let profile = if self.tls.is_some() {
            PROFILE_T1
        } else {
            PROFILE_N1
        };
        f.write_str(&format_wrapper(profile, &self.server_pub, &self.params))
    }
}

impl ClientObfs {
    /// Parse the `w` value of a node link. Bare `n1` is refused
    /// ([`WrapperError::BareN1Off`]): only `t1` is accepted.
    pub fn parse(value: &str) -> Result<Self, WrapperError> {
        if value.split('.').next() == Some(PROFILE_N1) {
            return Err(WrapperError::BareN1Off);
        }
        Self::parse_allowing_bare_n1(value)
    }

    /// [`Self::parse`] with bare `n1` accepted. Bare `n1` is switched off
    /// (TASK-768): this is for the node's own stored state, the tests of the
    /// `n1` layer and its rework — never for a link a person gives.
    pub fn parse_allowing_bare_n1(value: &str) -> Result<Self, WrapperError> {
        let mut fields = value.split('.');
        let profile = fields.next().unwrap_or_default();
        let tls = match profile {
            PROFILE_N1 => None,
            PROFILE_T1 => Some(TlsTarget::default()),
            _ => return Err(WrapperError::UnknownProfile(profile.to_string())),
        };
        let mut next = || {
            fields
                .next()
                .ok_or(WrapperError::Malformed("missing field"))
        };
        let server_pub = parse_key(next()?)?;
        let params = ObfsParams {
            hello_pad: parse_range(next()?)?,
            record_pad: parse_range(next()?)?,
            junk: parse_range(next()?)?,
            cover_secs: parse_range(next()?)?,
        };
        if fields.next().is_some() {
            return Err(WrapperError::Malformed("extra field"));
        }
        params.validate()?;
        Ok(Self {
            server_pub,
            params,
            tls,
        })
    }

    /// Add the link's `k` and `s`. Either one without a TLS profile is
    /// refused: the link would promise a check nobody makes.
    pub fn with_tls_fields(
        mut self,
        pin: Option<&str>,
        sni: Option<&str>,
    ) -> Result<Self, WrapperError> {
        if pin.is_none() && sni.is_none() {
            return Ok(self);
        }
        let Some(tls) = self.tls.as_mut() else {
            return Err(WrapperError::Malformed("k or s without a TLS profile"));
        };
        tls.pin = pin.map(parse_hex32).transpose()?;
        tls.sni = sni.filter(|s| !s.is_empty()).map(str::to_owned);
        Ok(self)
    }

    /// Ranges this link shapes traffic with.
    pub fn params(&self) -> ObfsParams {
        self.params
    }

    /// The TLS layer of a `t1` link; `None` for `n1`.
    pub fn tls(&self) -> Option<&TlsTarget> {
        self.tls.as_ref()
    }
}

fn format_wrapper(profile: &str, server_pub: &[u8; KEY_LEN], p: &ObfsParams) -> String {
    let hex: String = server_pub.iter().map(|b| format!("{b:02x}")).collect();
    let r = |r: (usize, usize)| format!("{}-{}", r.0, r.1);
    format!(
        "{profile}.{hex}.{}.{}.{}.{}",
        r(p.hello_pad),
        r(p.record_pad),
        r(p.junk),
        r(p.cover_secs)
    )
}

/// The node side of a wrapped listener.
#[derive(Clone)]
pub struct ServerObfs {
    key: Arc<StaticKey>,
    params: ObfsParams,
    replay: Arc<Mutex<ReplayCache>>,
    handshakes: Arc<Semaphore>,
    pending_by_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub(crate) sinks: Arc<Semaphore>,
    #[cfg(feature = "tls")]
    pub(crate) tls: Option<Arc<openssl::ssl::SslAcceptor>>,
}

impl ServerObfs {
    /// A wrapped listener with the node's key and the ranges of its link.
    pub fn new(key: StaticKey, params: ObfsParams) -> Result<Self, WrapperError> {
        params.validate()?;
        Ok(Self {
            key: Arc::new(key),
            params,
            replay: Arc::new(Mutex::new(ReplayCache::default())),
            handshakes: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            pending_by_ip: Arc::default(),
            sinks: Arc::new(Semaphore::new(MAX_SILENT_SINKS)),
            #[cfg(feature = "tls")]
            tls: None,
        })
    }

    /// A handshake slot for a connection from `peer`, or `None` when the node
    /// or that address already runs as many handshakes as it may.
    pub(crate) fn handshake_slot(&self, peer: Option<SocketAddr>) -> Option<HandshakeSlot> {
        let key = address_key(peer?.ip());
        let permit = self.handshakes.clone().try_acquire_owned().ok()?;
        let mut pending = self.pending_by_ip.lock().unwrap_or_else(|e| e.into_inner());
        let taken = pending.entry(key).or_insert(0);
        if *taken >= MAX_PENDING_HANDSHAKES_PER_IP {
            return None;
        }
        *taken += 1;
        Some(HandshakeSlot {
            _permit: permit,
            key,
            pending_by_ip: Arc::clone(&self.pending_by_ip),
        })
    }

    /// Whether this node serves `t1` rather than `n1`.
    pub fn is_tls(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "tls"))]
        false
    }

    /// The `w` value to publish in this node's link: `t1`. A node without
    /// TLS has no link to give — bare `n1` is switched off (TASK-768).
    pub fn link_value(&self) -> Result<String, WrapperError> {
        if !self.is_tls() {
            return Err(WrapperError::BareN1Off);
        }
        Ok(format_wrapper(PROFILE_T1, &self.key.public(), &self.params))
    }

    /// The bare `n1` value of this node's key and ranges. Bare `n1` is
    /// switched off (TASK-768): for the tests of the `n1` layer and its
    /// rework, never for a link a node publishes.
    pub fn bare_n1_link_value(&self) -> String {
        format_wrapper(PROFILE_N1, &self.key.public(), &self.params)
    }

    /// The node's static public key — the `<pub>` of its `w`.
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.key.public()
    }

    /// Ranges this node shapes its traffic with.
    pub fn params(&self) -> ObfsParams {
        self.params
    }

    /// Node state for storage: the link value with the secret key in place
    /// of the public one. Keep it like an identity file (mode 0600): whoever
    /// holds it answers as this node.
    pub fn to_state(&self) -> String {
        format_wrapper(PROFILE_N1, &self.key.to_bytes(), &self.params)
    }

    /// Restore a node saved with [`Self::to_state`].
    pub fn from_state(state: &str) -> Result<Self, WrapperError> {
        let parsed = ClientObfs::parse_allowing_bare_n1(state.trim())?;
        if parsed.tls.is_some() {
            return Err(WrapperError::Malformed("state is stored as n1"));
        }
        Self::new(StaticKey::from_bytes(parsed.server_pub), parsed.params)
    }
}

/// Nonces of recent hellos, oldest first.
#[derive(Default)]
struct ReplayCache {
    seen: HashMap<[u8; 24], u64>,
    order: VecDeque<([u8; 24], u64)>,
}

impl ReplayCache {
    /// Remember `nonce` seen at `now`; `false` if it was already there.
    fn insert(&mut self, nonce: [u8; 24], now: u64) -> bool {
        while let Some(&(old, at)) = self.order.front() {
            if now.saturating_sub(at) <= REPLAY_MEMORY_SECS && self.order.len() < REPLAY_CACHE_CAP {
                break;
            }
            self.order.pop_front();
            self.seen.remove(&old);
        }
        if self.seen.contains_key(&nonce) {
            return false;
        }
        self.seen.insert(nonce, now);
        self.order.push_back((nonce, now));
        true
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn to_io(e: ObfsError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}

fn timed_out() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "wrapper handshake timed out")
}

pub(crate) async fn discard<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut len: usize,
) -> std::io::Result<()> {
    let mut chunk = [0u8; 256];
    while len > 0 {
        let take = len.min(chunk.len());
        stream.read_exact(&mut chunk[..take]).await?;
        len -= take;
    }
    Ok(())
}

/// Run the client handshake on a fresh connection. An error means the node
/// did not answer as the node of this link; the caller treats it as a failed
/// connect.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    obfs: &ClientObfs,
) -> std::io::Result<Session> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let pad = pick(obfs.params.hello_pad.0, obfs.params.hello_pad.1);
        let (hs, hello) = crypto::client_start(&obfs.server_pub, unix_now(), pad).map_err(to_io)?;
        stream.write_all(&hello).await?;
        let mut reply = [0u8; SERVER_HELLO_LEN];
        stream.read_exact(&mut reply).await?;
        let server_pad = hs.server_pad(&reply).map_err(to_io)?;
        discard(stream, server_pad).await?;
        hs.finish(&reply).map_err(to_io)
    })
    .await
    .map_err(|_| timed_out())?
}

/// Why the node stays silent to a hello.
enum Refusal {
    /// Timeout or EOF before a whole hello: nothing to hold.
    Gone,
    /// A hello that is not ours, stale or replayed: hold in silence.
    Silence(&'static str),
}

impl ServerObfs {
    /// Open a client hello, check its clock and nonce. `Err` names why it
    /// is refused; nothing has been sent either way.
    pub(crate) fn check_hello(
        &self,
        hello: &[u8; CLIENT_HELLO_LEN],
    ) -> Result<AcceptedHello, &'static str> {
        let pad = pick(self.params.hello_pad.0, self.params.hello_pad.1);
        let accepted =
            crypto::server_accept(&self.key, hello, pad).map_err(|_| "hello does not open")?;
        let now = unix_now();
        if accepted.timestamp.abs_diff(now) > CLOCK_WINDOW_SECS {
            return Err("hello clock out of window");
        }
        let fresh = self
            .replay
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(accepted.nonce, now);
        if !fresh {
            return Err("replayed hello");
        }
        Ok(accepted)
    }
}

async fn read_hello(stream: &mut TcpStream, obfs: &ServerObfs) -> Result<AcceptedHello, Refusal> {
    let mut hello = [0u8; CLIENT_HELLO_LEN];
    stream
        .read_exact(&mut hello)
        .await
        .map_err(|_| Refusal::Gone)?;
    let accepted = obfs.check_hello(&hello).map_err(Refusal::Silence)?;
    discard(stream, accepted.client_pad)
        .await
        .map_err(|_| Refusal::Gone)?;
    Ok(accepted)
}

/// One running handshake: a node-wide slot and one of its address's.
pub(crate) struct HandshakeSlot {
    _permit: OwnedSemaphorePermit,
    key: IpAddr,
    pending_by_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        let mut pending = self.pending_by_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(taken) = pending.get_mut(&self.key) {
            *taken -= 1;
            if *taken == 0 {
                pending.remove(&self.key);
            }
        }
    }
}

/// The address a per-address cap counts under: the IPv4 host, or the /64 of
/// an IPv6 one — a single host usually holds a whole /64.
fn address_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        },
    }
}

/// Hold a connection the node will not serve in silence for a random while:
/// read and drop what it sends, answer nothing. With no room left for it the
/// connection is closed.
pub(crate) fn hold_in_silence(mut stream: TcpStream, obfs: &ServerObfs, reason: &'static str) {
    let Ok(sink) = obfs.sinks.clone().try_acquire_owned() else {
        return;
    };
    let peer = stream.peer_addr().ok();
    debug!(?peer, reason, "wrapper: holding in silence");
    tokio::spawn(async move {
        let hold = Duration::from_secs(pick(SINK_HOLD_SECS.0, SINK_HOLD_SECS.1) as u64);
        let mut chunk = vec![0u8; READ_CHUNK];
        let _ = tokio::time::timeout(hold, async {
            while matches!(stream.read(&mut chunk).await, Ok(n) if n > 0) {}
        })
        .await;
        drop(sink);
    });
}

/// Run the node handshake on an accepted connection. `None` — the
/// connection was refused and is already dealt with (held in silence or
/// closed); the caller just forgets it.
pub async fn server_handshake(
    mut stream: TcpStream,
    obfs: &ServerObfs,
) -> Option<(TcpStream, Session)> {
    let Some(slot) = obfs.handshake_slot(stream.peer_addr().ok()) else {
        hold_in_silence(stream, obfs, "no handshake slot");
        return None;
    };
    let outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_hello(&mut stream, obfs)).await;
    drop(slot);
    let reason = match outcome {
        Ok(Ok(accepted)) => {
            if stream.write_all(&accepted.reply).await.is_err() {
                return None;
            }
            return Some((stream, accepted.session));
        }
        Ok(Err(Refusal::Gone)) => return None,
        Ok(Err(Refusal::Silence(reason))) => reason,
        // A close right at the timeout would itself be a signature.
        Err(_) => "no hello in time",
    };
    hold_in_silence(stream, obfs, reason);
    None
}

/// Bridge a wrapped connection to an in-memory pipe and return the handler's
/// end of it. The pump lives as long as both directions do; when either
/// ends — EOF, a broken record, the handler dropping its end — the socket
/// and the pipe are dropped together, and the handler sees EOF.
pub fn spawn_pump(stream: TcpStream, session: Session, params: ObfsParams) -> DuplexStream {
    let peer = stream.peer_addr().ok();
    spawn_pump_io(stream, session, params, peer)
}

/// [`spawn_pump`] over any byte stream — the plaintext side of TLS under
/// `t1`. `peer` only labels the logs.
pub fn spawn_pump_io<S>(
    stream: S,
    session: Session,
    params: ObfsParams,
    peer: Option<SocketAddr>,
) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (app, pump_end) = tokio::io::duplex(PUMP_BUFFER);
    tokio::spawn(async move {
        let (tcp_rx, tcp_tx) = tokio::io::split(stream);
        let (pipe_rx, pipe_tx) = tokio::io::split(pump_end);
        let Session { sealer, opener } = session;
        let end = tokio::select! {
            r = inbound(tcp_rx, opener, pipe_tx) => r,
            r = outbound(pipe_rx, sealer, tcp_tx, params) => r,
        };
        match end {
            Ok(()) => trace!(?peer, "wrapper pump ended"),
            Err(e) => debug!(?peer, error = %e, "wrapper pump ended"),
        }
    });
    app
}

async fn inbound<R, W>(mut tcp: R, mut opener: Opener, mut pipe: W) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(READ_CHUNK);
    let mut chunk = vec![0u8; READ_CHUNK];
    loop {
        let n = tcp.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        while let Some(record) = opener.decode(&mut buf).map_err(to_io)? {
            if let Record::Data(data) = record {
                pipe.write_all(&data).await?;
            }
        }
    }
}

async fn outbound<R, W>(
    mut pipe: R,
    mut sealer: Sealer,
    mut tcp: W,
    params: ObfsParams,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let pad = |p: ObfsParams| pick(p.record_pad.0, p.record_pad.1);
    let cover = |p: ObfsParams| Duration::from_secs(pick(p.cover_secs.0, p.cover_secs.1) as u64);
    for _ in 0..pick(params.junk.0, params.junk.1) {
        tcp.write_all(&sealer.seal_pad(pad(params))).await?;
    }
    let mut chunk = vec![0u8; MAX_RECORD_DATA];
    let timer = tokio::time::sleep(cover(params));
    tokio::pin!(timer);
    loop {
        tokio::select! {
            read = pipe.read(&mut chunk) => {
                let n = read?;
                if n == 0 {
                    // The handler closed its side: pass the half-close on
                    // and let the peer's close end the inbound direction.
                    // Dropping the socket now could turn unread bytes into a
                    // reset; waiting without a bound would let a silent peer
                    // hold the pump.
                    tcp.shutdown().await?;
                    tokio::time::sleep(CLOSE_LINGER).await;
                    return Ok(());
                }
                tcp.write_all(&sealer.seal_data(&chunk[..n], pad(params))).await?;
            }
            () = &mut timer => {
                tcp.write_all(&sealer.seal_pad(pad(params))).await?;
                timer.as_mut().reset(tokio::time::Instant::now() + cover(params));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn link(tail: &str) -> String {
        format!("n1.{KEY_HEX}.{tail}")
    }

    #[test]
    fn link_value_roundtrips() {
        let server = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let value = server.bare_n1_link_value();
        let client = ClientObfs::parse_allowing_bare_n1(&value).unwrap();
        assert_eq!(client.server_pub, server.key.public());
        assert_eq!(client.params, server.params);
        assert_eq!(format!("{client:?}"), value);
    }

    #[test]
    fn state_restores_the_same_node() {
        let server = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let restored = ServerObfs::from_state(&format!("{}\n", server.to_state())).unwrap();
        assert_eq!(restored.bare_n1_link_value(), server.bare_n1_link_value());
        assert_ne!(server.to_state(), server.bare_n1_link_value());
    }

    /// TASK-768: bare `n1` is off, so a node without TLS issues no link.
    /// The check reads the issued value through `Debug`, so the same text
    /// holds whatever type the issuer returns.
    #[test]
    fn a_node_without_tls_issues_no_bare_n1_link() {
        let server = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let issued = format!("{:?}", server.link_value());
        assert!(!issued.contains("\"n1."), "issued a bare n1 link: {issued}");
    }

    /// TASK-768: a client refuses a bare `n1` link, and the error names
    /// the profile it refused and the one to ask for.
    #[test]
    fn a_client_refuses_a_bare_n1_link_by_name() {
        let err = ClientObfs::parse(&link("16-64.0-32.0-2.15-60"))
            .expect_err("a bare n1 link was accepted");
        let text = err.to_string();
        assert!(text.contains("\"n1\"") && text.contains("t1"), "{text}");
    }

    #[test]
    fn random_params_are_valid() {
        for _ in 0..500 {
            ObfsParams::random().validate().unwrap();
        }
    }

    #[test]
    fn unknown_profile_fails_closed() {
        assert_eq!(
            ClientObfs::parse("tls.abc"),
            Err(WrapperError::UnknownProfile("tls".into()))
        );
        assert_eq!(
            ClientObfs::parse(""),
            Err(WrapperError::UnknownProfile(String::new()))
        );
    }

    #[test]
    fn malformed_values_are_refused() {
        // Allowing bare `n1`: `parse` would refuse every value for its
        // profile alone, and the checks below would prove nothing.
        assert!(ClientObfs::parse_allowing_bare_n1(&link("16-64.0-32.0-2.15-60")).is_ok());
        for bad in [
            link("16-64.0-32.0-2"),           // missing field
            link("16-64.0-32.0-2.15-60.1-2"), // extra field
            link("64-16.0-32.0-2.15-60"),     // lo above hi
            link("16-2000.0-32.0-2.15-60"),   // hello pad ceiling
            link("16-64.0-2000.0-2.15-60"),   // record pad ceiling
            link("16-64.0-32.0-9.15-60"),     // junk ceiling
            link("16-64.0-32.0-2.5-60"),      // cover floor
            link("16-64.0-32.0-2.15-4000"),   // cover ceiling
            link("16-64.0-32.0-2.+15-60"),    // sign
            link("16.0-32.0-2.15-60"),        // no dash
            format!("n1.{}.16-64.0-32.0-2.15-60", &KEY_HEX[..62]),
            format!("n1.{}.16-64.0-32.0-2.15-60", KEY_HEX.to_uppercase()),
        ] {
            assert!(
                ClientObfs::parse_allowing_bare_n1(&bad).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn replay_cache_refuses_a_repeat_and_forgets_old_nonces() {
        let mut cache = ReplayCache::default();
        assert!(cache.insert([1; 24], 1000));
        assert!(!cache.insert([1; 24], 1001));
        assert!(cache.insert([2; 24], 1001));
        // Past the memory the nonce is forgotten; the clock window refuses
        // such a hello before the cache is asked.
        assert!(cache.insert([1; 24], 1000 + REPLAY_MEMORY_SECS + 1));
    }
}
