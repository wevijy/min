// SPDX-License-Identifier: Apache-2.0
//! Obfuscation profile `n1` of the node-link wrapper field `w`
//! (design `NET-RENDEZVOUS`): the sans-io handshake and record
//! layer. The async side — sockets, timeouts, replay cache, padding choice —
//! lives in `min_transport::obfs`.
//!
//! The wrapper hides the TCP stream to a node, not its content: bodies are
//! already closed by the PQ hybrid. What it removes is the plain-text
//! signature of Min on the wire — the HDLC flag `0x7E` that opens and closes
//! every frame, and frame sizes that repeat Reticulum packet sizes.
//!
//! ```text
//! client hello  nonce(24) | E ^ mask(32) | box_c(ts u64, pad u16)(26) | pad
//! server hello  F ^ mask(32) | box_s(pad u16)(18) | pad
//! record        len ^ mask(2) | box(kind u8, data_len u16, data, zeros)
//! ```
//!
//! Nothing on the wire is a constant or a length in the clear: to anyone
//! without the node's static public key `S` every byte is keyed output.
//!
//! - `S` comes from the link. It keys the mask over the ephemeral key `E`,
//!   and `X25519(e, S)` keys the client box, so only a client that knows `S`
//!   can produce a hello the node opens. Everyone else gets silence — that
//!   part is the caller's (`min_transport::obfs`).
//! - The server box is keyed by `X25519(e, S)` and `X25519(f, E)`: only the
//!   holder of `s` can produce it, which is how the client knows it reached
//!   the node the link names (the pin of this profile).
//! - Session keys cover both DH results and the transcript; each direction
//!   has its own data and length keys and a record counter as the nonce.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::{Rng, RngExt};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::hkdf_kdf::derive_array;

/// Length of an X25519 key, public or secret.
pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const TS_LEN: usize = 8;
const PAD_FIELD_LEN: usize = 2;
const CLIENT_BOX_OFFSET: usize = NONCE_LEN + KEY_LEN;

/// Fixed part of the client hello; its random padding follows.
pub const CLIENT_HELLO_LEN: usize = CLIENT_BOX_OFFSET + TS_LEN + PAD_FIELD_LEN + TAG_LEN;
/// Fixed part of the server hello; its random padding follows.
pub const SERVER_HELLO_LEN: usize = KEY_LEN + PAD_FIELD_LEN + TAG_LEN;
/// Ceiling of hello padding. A larger claim is a broken or hostile hello.
pub const MAX_HELLO_PAD: usize = 1024;

/// Masked length prefix of a record.
pub const RECORD_HEADER_LEN: usize = 2;
const RECORD_PREFIX_LEN: usize = 3;
/// Most payload bytes one record carries; longer writes are cut.
pub const MAX_RECORD_DATA: usize = 4096;
/// Ceiling of record padding.
pub const MAX_RECORD_PAD: usize = 1024;
const MAX_RECORD_BODY: usize = RECORD_PREFIX_LEN + MAX_RECORD_DATA + MAX_RECORD_PAD + TAG_LEN;
const MIN_RECORD_BODY: usize = RECORD_PREFIX_LEN + TAG_LEN;

const KIND_DATA: u8 = 0;
const KIND_PAD: u8 = 1;

const LABEL: &[u8] = b"min-obfs-n1";
const INFO_E_MASK: &[u8] = b"min-obfs-n1 e-mask";
const INFO_C_BOX: &[u8] = b"min-obfs-n1 c-box";
const INFO_F_MASK: &[u8] = b"min-obfs-n1 f-mask";
const INFO_S_BOX: &[u8] = b"min-obfs-n1 s-box";
const INFO_SESSION: &[u8] = b"min-obfs-n1 session";

type HmacSha256 = Hmac<Sha256>;

/// Why a handshake or a record was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ObfsError {
    /// The client hello does not open under this node's key.
    #[error("client hello does not open")]
    ClientHello,
    /// The server hello does not open: a different node, or a tampered one.
    #[error("server hello does not open: not the node the link names")]
    ServerHello,
    /// A peer sent a low-order key, so the DH result is not secret.
    #[error("non-contributory key exchange")]
    NonContributory,
    /// Declared hello padding above [`MAX_HELLO_PAD`].
    #[error("hello padding {0} above the ceiling")]
    HelloPad(usize),
    /// A record length outside the possible range.
    #[error("record length {0} out of range")]
    RecordLength(usize),
    /// A record that does not open, or whose inner layout is broken.
    #[error("record does not open")]
    Record,
}

/// The node's static key of this profile. Its public half goes into the link.
pub struct StaticKey(StaticSecret);

impl StaticKey {
    /// A fresh random key.
    pub fn generate() -> Self {
        Self(StaticSecret::random())
    }

    /// Restore a key saved with [`Self::to_bytes`].
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// Secret bytes for storage.
    pub fn to_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// Public half, as the link carries it.
    pub fn public(&self) -> [u8; KEY_LEN] {
        PublicKey::from(&self.0).to_bytes()
    }
}

/// A uniform pick from `lo..=hi`; `lo > hi` is read as `hi..=lo`.
pub fn pick(lo: usize, hi: usize) -> usize {
    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
    UnwrapErr(SysRng).random_range(lo..=hi)
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    UnwrapErr(SysRng).fill_bytes(&mut out);
    out
}

fn xor_into(dst: &mut [u8], mask: &[u8]) {
    for (d, m) in dst.iter_mut().zip(mask) {
        *d ^= m;
    }
}

fn dh(
    secret: &StaticSecret,
    public: &[u8; KEY_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, ObfsError> {
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    if !shared.was_contributory() {
        return Err(ObfsError::NonContributory);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

fn seal_box(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(
            &XNonce::from([0u8; NONCE_LEN]),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encrypt does not fail on valid inputs")
}

fn open_box(key: &[u8; KEY_LEN], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            &XNonce::from([0u8; NONCE_LEN]),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

fn concat(a: &[u8], b: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(a.len() + b.len()));
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

fn client_box_key(
    ss1: &[u8; KEY_LEN],
    nonce: &[u8],
    server_pub: &[u8; KEY_LEN],
    eph_pub: &[u8; KEY_LEN],
) -> Zeroizing<[u8; KEY_LEN]> {
    let info = [INFO_C_BOX, server_pub, eph_pub].concat();
    derive_array::<KEY_LEN>(ss1, Some(nonce), &info)
}

fn transcript(client_header: &[u8], masked_f: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LABEL);
    h.update(client_header);
    h.update(masked_f);
    h.finalize().into()
}

fn session_keys(ikm: &[u8], th: &[u8; 32], box_s: &[u8]) -> Zeroizing<[u8; 4 * KEY_LEN]> {
    let mut h = Sha256::new();
    h.update(th);
    h.update(box_s);
    let th2: [u8; 32] = h.finalize().into();
    derive_array::<{ 4 * KEY_LEN }>(ikm, Some(&th2), INFO_SESSION)
}

fn key_at(keys: &[u8; 4 * KEY_LEN], index: usize) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&keys[index * KEY_LEN..(index + 1) * KEY_LEN]);
    out
}

/// Both directions of an established wrapper session.
pub struct Session {
    /// Seals what this side sends.
    pub sealer: Sealer,
    /// Opens what this side receives.
    pub opener: Opener,
}

impl Session {
    fn new(keys: &[u8; 4 * KEY_LEN], is_client: bool) -> Self {
        let c2s = Direction::new(key_at(keys, 0), key_at(keys, 1));
        let s2c = Direction::new(key_at(keys, 2), key_at(keys, 3));
        let (send, recv) = if is_client { (c2s, s2c) } else { (s2c, c2s) };
        Self {
            sealer: Sealer(send),
            opener: Opener(recv),
        }
    }
}

struct Direction {
    data_key: Zeroizing<[u8; KEY_LEN]>,
    len_key: Zeroizing<[u8; KEY_LEN]>,
    counter: u64,
}

impl Direction {
    fn new(data_key: Zeroizing<[u8; KEY_LEN]>, len_key: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self {
            data_key,
            len_key,
            counter: 0,
        }
    }

    fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        nonce
    }

    fn len_mask(&self) -> [u8; RECORD_HEADER_LEN] {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.len_key[..]).expect("HMAC takes any key");
        mac.update(&self.counter.to_le_bytes());
        let tag = mac.finalize().into_bytes();
        [tag[0], tag[1]]
    }

    fn advance(&mut self) {
        self.counter = self
            .counter
            .checked_add(1)
            .expect("2^64 records on one connection");
    }
}

/// What one record carried.
#[derive(Debug, PartialEq, Eq)]
pub enum Record {
    /// Bytes of the wrapped stream.
    Data(Vec<u8>),
    /// Padding only: junk at the start or cover traffic.
    Pad,
}

/// Seals outgoing records of one direction.
pub struct Sealer(Direction);

impl Sealer {
    /// A record carrying `data` (at most [`MAX_RECORD_DATA`]) and `pad` zero
    /// bytes of padding (at most [`MAX_RECORD_PAD`]).
    pub fn seal_data(&mut self, data: &[u8], pad: usize) -> Vec<u8> {
        self.seal(KIND_DATA, data, pad)
    }

    /// A record of padding only.
    pub fn seal_pad(&mut self, pad: usize) -> Vec<u8> {
        self.seal(KIND_PAD, &[], pad)
    }

    fn seal(&mut self, kind: u8, data: &[u8], pad: usize) -> Vec<u8> {
        assert!(
            data.len() <= MAX_RECORD_DATA,
            "record data above the ceiling"
        );
        assert!(pad <= MAX_RECORD_PAD, "record padding above the ceiling");
        let d = &mut self.0;
        let mut plain = Zeroizing::new(Vec::with_capacity(RECORD_PREFIX_LEN + data.len() + pad));
        plain.push(kind);
        plain.extend_from_slice(&(data.len() as u16).to_be_bytes());
        plain.extend_from_slice(data);
        let padded_len = plain.len() + pad;
        plain.resize(padded_len, 0);
        let body_len = (plain.len() + TAG_LEN) as u16;
        let len_bytes = body_len.to_be_bytes();
        let body = XChaCha20Poly1305::new((&*d.data_key).into())
            .encrypt(
                &XNonce::from(d.nonce()),
                Payload {
                    msg: &plain,
                    aad: &len_bytes,
                },
            )
            .expect("XChaCha20-Poly1305 encrypt does not fail on valid inputs");
        let mut header = len_bytes;
        xor_into(&mut header, &d.len_mask());
        d.advance();
        let mut out = Vec::with_capacity(RECORD_HEADER_LEN + body.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        out
    }
}

/// Opens incoming records of one direction.
pub struct Opener(Direction);

impl Opener {
    /// Take one whole record from the front of `buf`. `Ok(None)` — not all
    /// of it has arrived yet. An error means the stream is broken or forged,
    /// and the connection must go: records carry no resynchronisation.
    pub fn decode(&mut self, buf: &mut Vec<u8>) -> Result<Option<Record>, ObfsError> {
        if buf.len() < RECORD_HEADER_LEN {
            return Ok(None);
        }
        let d = &mut self.0;
        let mut len_bytes = [buf[0], buf[1]];
        xor_into(&mut len_bytes, &d.len_mask());
        let body_len = u16::from_be_bytes(len_bytes) as usize;
        if !(MIN_RECORD_BODY..=MAX_RECORD_BODY).contains(&body_len) {
            return Err(ObfsError::RecordLength(body_len));
        }
        if buf.len() < RECORD_HEADER_LEN + body_len {
            return Ok(None);
        }
        let plain = XChaCha20Poly1305::new((&*d.data_key).into())
            .decrypt(
                &XNonce::from(d.nonce()),
                Payload {
                    msg: &buf[RECORD_HEADER_LEN..RECORD_HEADER_LEN + body_len],
                    aad: &len_bytes,
                },
            )
            .map_err(|_| ObfsError::Record)?;
        buf.drain(..RECORD_HEADER_LEN + body_len);
        d.advance();
        let data_len = u16::from_be_bytes([plain[1], plain[2]]) as usize;
        if RECORD_PREFIX_LEN + data_len > plain.len() {
            return Err(ObfsError::Record);
        }
        match plain[0] {
            KIND_DATA => Ok(Some(Record::Data(
                plain[RECORD_PREFIX_LEN..RECORD_PREFIX_LEN + data_len].to_vec(),
            ))),
            KIND_PAD => Ok(Some(Record::Pad)),
            _ => Err(ObfsError::Record),
        }
    }
}

/// Client state between sending its hello and reading the server's.
pub struct ClientHandshake {
    eph: StaticSecret,
    ss1: Zeroizing<[u8; KEY_LEN]>,
    header: [u8; CLIENT_HELLO_LEN],
}

/// Start a handshake with the node whose public key is `server_pub`.
/// Returns the state and the bytes to send: the hello and `pad` random bytes.
pub fn client_start(
    server_pub: &[u8; KEY_LEN],
    now_unix: u64,
    pad: usize,
) -> Result<(ClientHandshake, Vec<u8>), ObfsError> {
    if pad > MAX_HELLO_PAD {
        return Err(ObfsError::HelloPad(pad));
    }
    let eph = StaticSecret::random();
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let ss1 = dh(&eph, server_pub)?;

    let mut header = [0u8; CLIENT_HELLO_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut header[..NONCE_LEN]);
    let nonce = header[..NONCE_LEN].to_vec();
    let mask = derive_array::<KEY_LEN>(server_pub, Some(&nonce), INFO_E_MASK);
    header[NONCE_LEN..CLIENT_BOX_OFFSET].copy_from_slice(&eph_pub);
    xor_into(&mut header[NONCE_LEN..CLIENT_BOX_OFFSET], &mask[..]);

    let key = client_box_key(&ss1, &nonce, server_pub, &eph_pub);
    let mut plain = [0u8; TS_LEN + PAD_FIELD_LEN];
    plain[..TS_LEN].copy_from_slice(&now_unix.to_be_bytes());
    plain[TS_LEN..].copy_from_slice(&(pad as u16).to_be_bytes());
    let sealed = seal_box(&key, &header[..CLIENT_BOX_OFFSET], &plain);
    header[CLIENT_BOX_OFFSET..].copy_from_slice(&sealed);

    let mut wire = header.to_vec();
    wire.extend_from_slice(&random_bytes(pad));
    Ok((ClientHandshake { eph, ss1, header }, wire))
}

impl ClientHandshake {
    /// Padding length the server hello declares; read that many bytes after
    /// it and drop them.
    pub fn server_pad(&self, reply: &[u8; SERVER_HELLO_LEN]) -> Result<usize, ObfsError> {
        Ok(self.open_reply(reply)?.0)
    }

    /// Check the server hello and derive the session.
    pub fn finish(self, reply: &[u8; SERVER_HELLO_LEN]) -> Result<Session, ObfsError> {
        let (_, keys) = self.open_reply(reply)?;
        Ok(Session::new(&keys, true))
    }

    fn open_reply(
        &self,
        reply: &[u8; SERVER_HELLO_LEN],
    ) -> Result<(usize, Zeroizing<[u8; 4 * KEY_LEN]>), ObfsError> {
        let nonce = &self.header[..NONCE_LEN];
        let mask = derive_array::<KEY_LEN>(&self.ss1[..], Some(nonce), INFO_F_MASK);
        let mut f_pub = [0u8; KEY_LEN];
        f_pub.copy_from_slice(&reply[..KEY_LEN]);
        xor_into(&mut f_pub, &mask[..]);
        let ss2 = dh(&self.eph, &f_pub).map_err(|_| ObfsError::ServerHello)?;
        let ikm = concat(&self.ss1[..], &ss2[..]);
        let th = transcript(&self.header, &reply[..KEY_LEN]);
        let key = derive_array::<KEY_LEN>(&ikm, Some(&th), INFO_S_BOX);
        let box_s = &reply[KEY_LEN..];
        let plain = open_box(&key, &th, box_s).ok_or(ObfsError::ServerHello)?;
        let pad = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        if pad > MAX_HELLO_PAD {
            return Err(ObfsError::HelloPad(pad));
        }
        Ok((pad, session_keys(&ikm, &th, box_s)))
    }
}

/// A client hello the node opened. The caller still checks
/// [`Self::timestamp`] and [`Self::nonce`] against replay before it sends
/// [`Self::reply`]; until then nothing has left the node.
pub struct AcceptedHello {
    /// Random nonce of the hello, the replay-cache key.
    pub nonce: [u8; NONCE_LEN],
    /// Client clock, unix seconds.
    pub timestamp: u64,
    /// Random bytes that follow the hello; read and drop them.
    pub client_pad: usize,
    /// Server hello with its padding, to send once the hello is accepted.
    pub reply: Vec<u8>,
    /// The established session.
    pub session: Session,
}

/// Open a client hello with the node's key and prepare the reply with `pad`
/// bytes of padding. Any error means: stay silent.
pub fn server_accept(
    key: &StaticKey,
    hello: &[u8; CLIENT_HELLO_LEN],
    pad: usize,
) -> Result<AcceptedHello, ObfsError> {
    if pad > MAX_HELLO_PAD {
        return Err(ObfsError::HelloPad(pad));
    }
    let server_pub = key.public();
    let nonce = &hello[..NONCE_LEN];
    let e_mask = derive_array::<KEY_LEN>(&server_pub, Some(nonce), INFO_E_MASK);
    let mut eph_pub = [0u8; KEY_LEN];
    eph_pub.copy_from_slice(&hello[NONCE_LEN..CLIENT_BOX_OFFSET]);
    xor_into(&mut eph_pub, &e_mask[..]);
    let ss1 = dh(&key.0, &eph_pub).map_err(|_| ObfsError::ClientHello)?;
    let c_key = client_box_key(&ss1, nonce, &server_pub, &eph_pub);
    let plain = open_box(
        &c_key,
        &hello[..CLIENT_BOX_OFFSET],
        &hello[CLIENT_BOX_OFFSET..],
    )
    .ok_or(ObfsError::ClientHello)?;
    let mut ts = [0u8; TS_LEN];
    ts.copy_from_slice(&plain[..TS_LEN]);
    let client_pad = u16::from_be_bytes([plain[TS_LEN], plain[TS_LEN + 1]]) as usize;
    if client_pad > MAX_HELLO_PAD {
        return Err(ObfsError::HelloPad(client_pad));
    }

    let eph_f = StaticSecret::random();
    let f_pub = PublicKey::from(&eph_f).to_bytes();
    let ss2 = dh(&eph_f, &eph_pub).map_err(|_| ObfsError::ClientHello)?;
    let f_mask = derive_array::<KEY_LEN>(&ss1[..], Some(nonce), INFO_F_MASK);
    let mut masked_f = f_pub;
    xor_into(&mut masked_f, &f_mask[..]);

    let ikm = concat(&ss1[..], &ss2[..]);
    let th = transcript(hello, &masked_f);
    let s_key = derive_array::<KEY_LEN>(&ikm, Some(&th), INFO_S_BOX);
    let box_s = seal_box(&s_key, &th, &(pad as u16).to_be_bytes());
    let keys = session_keys(&ikm, &th, &box_s);

    let mut reply = Vec::with_capacity(SERVER_HELLO_LEN + pad);
    reply.extend_from_slice(&masked_f);
    reply.extend_from_slice(&box_s);
    reply.extend_from_slice(&random_bytes(pad));

    let mut nonce_out = [0u8; NONCE_LEN];
    nonce_out.copy_from_slice(nonce);
    Ok(AcceptedHello {
        nonce: nonce_out,
        timestamp: u64::from_be_bytes(ts),
        client_pad,
        reply,
        session: Session::new(&keys, false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
        bytes[..N].try_into().unwrap()
    }

    /// A full handshake; returns (client session, server session, accepted).
    fn handshake(key: &StaticKey, now: u64) -> (Session, Session, u64) {
        let (client, hello) = client_start(&key.public(), now, 37).unwrap();
        assert_eq!(hello.len(), CLIENT_HELLO_LEN + 37);
        let accepted = server_accept(key, &fixed(&hello), 11).unwrap();
        assert_eq!(accepted.client_pad, 37);
        assert_eq!(accepted.reply.len(), SERVER_HELLO_LEN + 11);
        let reply: [u8; SERVER_HELLO_LEN] = fixed(&accepted.reply);
        assert_eq!(client.server_pad(&reply).unwrap(), 11);
        let client_session = client.finish(&reply).unwrap();
        (client_session, accepted.session, accepted.timestamp)
    }

    #[test]
    fn handshake_then_records_both_ways() {
        let key = StaticKey::generate();
        let (mut c, mut s, ts) = handshake(&key, 1_790_000_000);
        assert_eq!(ts, 1_790_000_000);

        let mut wire = c.sealer.seal_data(b"hello node", 5);
        wire.extend(c.sealer.seal_pad(40));
        wire.extend(c.sealer.seal_data(&[0x7E; 300], 0));
        assert_eq!(
            s.opener.decode(&mut wire),
            Ok(Some(Record::Data(b"hello node".to_vec())))
        );
        assert_eq!(s.opener.decode(&mut wire), Ok(Some(Record::Pad)));
        assert_eq!(
            s.opener.decode(&mut wire),
            Ok(Some(Record::Data(vec![0x7E; 300])))
        );
        assert_eq!(s.opener.decode(&mut wire), Ok(None));
        assert!(wire.is_empty());

        let mut back = s.sealer.seal_data(b"reply", 9);
        assert_eq!(
            c.opener.decode(&mut back),
            Ok(Some(Record::Data(b"reply".to_vec())))
        );
    }

    #[test]
    fn partial_record_waits_for_the_rest() {
        let key = StaticKey::generate();
        let (mut c, mut s, _) = handshake(&key, 1);
        let wire = c.sealer.seal_data(b"abc", 3);
        let mut buf = Vec::new();
        for (i, byte) in wire.iter().enumerate() {
            buf.push(*byte);
            let got = s.opener.decode(&mut buf).unwrap();
            if i + 1 < wire.len() {
                assert_eq!(got, None, "decoded early at byte {i}");
            } else {
                assert_eq!(got, Some(Record::Data(b"abc".to_vec())));
            }
        }
    }

    #[test]
    fn hello_without_the_node_key_is_refused() {
        let node = StaticKey::generate();
        let other = StaticKey::generate();
        let (_, hello) = client_start(&other.public(), 1, 0).unwrap();
        assert_eq!(
            server_accept(&node, &fixed(&hello), 0).err(),
            Some(ObfsError::ClientHello)
        );
        let noise = random_bytes(CLIENT_HELLO_LEN);
        assert_eq!(
            server_accept(&node, &fixed(&noise), 0).err(),
            Some(ObfsError::ClientHello)
        );
    }

    #[test]
    fn a_flipped_hello_byte_is_refused() {
        let key = StaticKey::generate();
        let (_, hello) = client_start(&key.public(), 1, 0).unwrap();
        for i in 0..CLIENT_HELLO_LEN {
            let mut bad: [u8; CLIENT_HELLO_LEN] = fixed(&hello);
            bad[i] ^= 0x01;
            assert!(
                server_accept(&key, &bad, 0).is_err(),
                "byte {i} flip accepted"
            );
        }
    }

    #[test]
    fn reply_from_another_node_is_refused() {
        let node = StaticKey::generate();
        let impostor = StaticKey::generate();
        let (client, _) = client_start(&node.public(), 1, 0).unwrap();
        // The impostor cannot open the hello at all, so it can only guess a
        // reply; a real node's reply to a different hello is the best guess.
        let (_, other_hello) = client_start(&impostor.public(), 1, 0).unwrap();
        let other = server_accept(&impostor, &fixed(&other_hello), 0).unwrap();
        assert_eq!(
            client.finish(&fixed(&other.reply)).err(),
            Some(ObfsError::ServerHello)
        );
    }

    #[test]
    fn a_flipped_reply_byte_is_refused() {
        let key = StaticKey::generate();
        let (client, hello) = client_start(&key.public(), 1, 0).unwrap();
        let accepted = server_accept(&key, &fixed(&hello), 0).unwrap();
        for i in 0..SERVER_HELLO_LEN {
            let mut bad: [u8; SERVER_HELLO_LEN] = fixed(&accepted.reply);
            bad[i] ^= 0x01;
            assert!(client.server_pad(&bad).is_err(), "byte {i} flip accepted");
        }
    }

    #[test]
    fn tampered_or_replayed_record_breaks_the_stream() {
        let key = StaticKey::generate();
        let (mut c, mut s, _) = handshake(&key, 1);
        let first = c.sealer.seal_data(b"one", 0);
        let mut tampered = first.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(s.opener.decode(&mut tampered), Err(ObfsError::Record));

        let (mut c, mut s, _) = handshake(&key, 1);
        let first = c.sealer.seal_data(b"one", 0);
        let mut buf = first.clone();
        assert!(s.opener.decode(&mut buf).unwrap().is_some());
        // The same record again: the counter moved, so it no longer opens
        // (or its masked length is out of range). The length unmasks to a
        // random value; padding the buffer to the largest record keeps an
        // in-range length from reading as "not all of it has arrived yet".
        let mut replay = first;
        replay.resize(RECORD_HEADER_LEN + MAX_RECORD_BODY, 0);
        assert!(s.opener.decode(&mut replay).is_err());
    }

    #[test]
    fn no_constant_bytes_across_connections() {
        // Two hellos and two first records to the same node share no byte
        // position with a fixed value — the property the HDLC flag broke.
        let key = StaticKey::generate();
        let samples: Vec<Vec<u8>> = (0..64)
            .map(|_| {
                let (client, hello) = client_start(&key.public(), 1, 0).unwrap();
                let accepted = server_accept(&key, &fixed(&hello), 0).unwrap();
                let mut c = client.finish(&fixed(&accepted.reply)).unwrap();
                let mut wire = hello;
                wire.extend(c.sealer.seal_data(&[0x7E; 8], 0));
                wire
            })
            .collect();
        for pos in 0..samples[0].len() {
            let first = samples[0][pos];
            assert!(
                samples.iter().any(|s| s[pos] != first),
                "byte {pos} is the same in 64 connections"
            );
        }
    }

    #[test]
    fn padding_ceilings_hold() {
        let key = StaticKey::generate();
        assert_eq!(
            client_start(&key.public(), 1, MAX_HELLO_PAD + 1).err(),
            Some(ObfsError::HelloPad(MAX_HELLO_PAD + 1))
        );
        let (_, hello) = client_start(&key.public(), 1, 0).unwrap();
        assert!(server_accept(&key, &fixed(&hello), MAX_HELLO_PAD + 1).is_err());
        let (mut c, mut s, _) = handshake(&key, 1);
        let mut big = c.sealer.seal_data(&[1; MAX_RECORD_DATA], MAX_RECORD_PAD);
        assert_eq!(
            s.opener.decode(&mut big),
            Ok(Some(Record::Data(vec![1; MAX_RECORD_DATA])))
        );
    }

    #[test]
    fn static_key_survives_storage() {
        let key = StaticKey::generate();
        let restored = StaticKey::from_bytes(*key.to_bytes());
        assert_eq!(key.public(), restored.public());
    }

    #[test]
    fn pick_stays_in_range() {
        for _ in 0..200 {
            let v = pick(3, 7);
            assert!((3..=7).contains(&v));
        }
        assert_eq!(pick(5, 5), 5);
        assert!((2..=9).contains(&pick(9, 2)));
    }
}
