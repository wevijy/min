// SPDX-License-Identifier: Apache-2.0
//! Resource wire codec (RNS step RES). Reference: `python-rns/RNS/Resource.py`.
//!
//! `Resource` transfers an arbitrary amount of data over a Link: slicing into
//! parts (`context=RESOURCE` 0x01), `ResourceAdvertisement` (umsgpack dict,
//! `context=RESOURCE_ADV` 0x02), part requests (`RESOURCE_REQ` 0x03),
//! hashmap update (`RESOURCE_HMU` 0x04), proof (`RESOURCE_PRF` 0x05), cancels
//! by the initiator/receiver (`RESOURCE_ICL` 0x06 / `RESOURCE_RCL` 0x07).
//!
//! Layer split (mirrors `channel` ↔ `min-channel`): here are the **wire codec
//! constants and framing** (the lower layer, min-packet); the state machine
//! (window/retry/watchdog/segmentation) is the `min-resource` crate.
//!
//! The anchors are derived from `python-rns` as constants (NOT at runtime — the lesson
//! of `MAX_DATA_LEN` in Buffer S4b: slicing determinism).
//!
//! R0 (context bytes + anchors) and R1 (codec) are both in place — they are below in
//! this same file. `ResourceAdvertisement::{pack,unpack}` are checked byte-exact against
//! a REAL python-rns 1.2.5 (`tests/interop/resource_vectors.json`, tests in
//! `tests/resource_compat.rs`); golden vectors exist for ADV (wire + flags), REQ and
//! HMU. PRF/ICL/RCL codecs are pack-only with no golden vector — their payload is
//! `hash ‖ proof` / a bare `hash`; the Link receiver parses it.

/// `Packet.RESOURCE` — a part of a Resource stream. (`Resource.py` →
/// `RNS.Packet(link, data, context=RNS.Packet.RESOURCE)`.)
pub const RESOURCE_CONTEXT: u8 = 0x01;
/// `Packet.RESOURCE_ADV` — `ResourceAdvertisement` (umsgpack dict).
pub const RESOURCE_ADV_CONTEXT: u8 = 0x02;
/// `Packet.RESOURCE_REQ` — request for missing parts by the receiver.
pub const RESOURCE_REQ_CONTEXT: u8 = 0x03;
/// `Packet.RESOURCE_HMU` — hashmap update (continuation of the hash map).
pub const RESOURCE_HMU_CONTEXT: u8 = 0x04;
/// `Packet.RESOURCE_PRF` — completion proof (`packet_type=PROOF`).
pub const RESOURCE_PRF_CONTEXT: u8 = 0x05;
/// `Packet.RESOURCE_ICL` — cancel by the initiator (initiator cancel).
pub const RESOURCE_ICL_CONTEXT: u8 = 0x06;
/// `Packet.RESOURCE_RCL` — cancel/reject by the receiver (receiver cancel).
pub const RESOURCE_RCL_CONTEXT: u8 = 0x07;

/// `Resource.MAPHASH_LEN` — length of a part's map hash (`get_map_hash` =
/// `full_hash(data+random_hash)[:4]`).
pub const MAPHASH_LEN: usize = 4;

/// `Resource.HASHMAP_IS_NOT_EXHAUSTED` — sentinel byte `request_data[0]`
/// in `RESOURCE_REQ`: the receiver's hashmap still contains hashes (`:139`).
pub const HASHMAP_IS_NOT_EXHAUSTED: u8 = 0x00;
/// `Resource.HASHMAP_IS_EXHAUSTED` — the hashmap is exhausted, HMU needed
/// (`:140`); the payload then carries `last_map_hash[MAPHASH_LEN]`.
pub const HASHMAP_IS_EXHAUSTED: u8 = 0xFF;

/// `Resource.RANDOM_HASH_SIZE` — the random hash prefix before the body
/// (`data = get_random_hash()[:4] + payload`).
pub const RANDOM_HASH_SIZE: usize = 4;

/// `ResourceAdvertisement.OVERHEAD` — reserve for the non-`m` fields of the
/// advertisement dict when computing `HASHMAP_MAX_LEN`.
pub const ADV_OVERHEAD: usize = 134;

/// `ResourceAdvertisement.HASHMAP_MAX_LEN` =
/// `floor((Link.MDU - OVERHEAD) / MAPHASH_LEN)`.
/// Pinned as a constant: `floor((431 - 134) / 4) = 74`.
///
/// **431 here is RNS's `Link.MDU`, and this is NOT a typo.** The number lives on
/// the wire: `HASHMAP_MAX_LEN` determines the size of the advertisement field and is
/// pinned against python-rns (`resource_compat.rs`). Our own `SDU` with `PKT-F12b`
/// equals `mtu::LINK_MDU` = 438 (TASK-636), but THIS constant must not be recalculated from it —
/// interop would break. There is no link between them: here it is a literal, and the
/// derivation is given as a provenance note.
pub const HASHMAP_MAX_LEN: usize = 74;

/// `ResourceAdvertisement.COLLISION_GUARD_SIZE` =
/// `2*Resource.WINDOW_MAX + HASHMAP_MAX_LEN` = `2*75 + 74 = 224`.
pub const COLLISION_GUARD_SIZE: usize = 224;

// --- ResourceAdvertisement flag-byte layout (`Resource.py:1307`) ---
// `f = 0x00 | x<<5 | p<<4 | u<<3 | s<<2 | c<<1 | e`
// e=encrypted, c=compressed, s=split, u=is_request, p=is_response,
// x=has_metadata. Unpacking is the mirror (`unpack`: `(f>>n)&1`).
/// Bit `e` — encrypted (position 0).
pub const ADV_FLAG_ENCRYPTED_SHIFT: u8 = 0;
/// Bit `c` — compressed (position 1).
pub const ADV_FLAG_COMPRESSED_SHIFT: u8 = 1;
/// Bit `s` — split (position 2).
pub const ADV_FLAG_SPLIT_SHIFT: u8 = 2;
/// Bit `u` — is_request (position 3).
pub const ADV_FLAG_IS_REQUEST_SHIFT: u8 = 3;
/// Bit `p` — is_response (position 4).
pub const ADV_FLAG_IS_RESPONSE_SHIFT: u8 = 4;
/// Bit `x` — has_metadata (position 5).
pub const ADV_FLAG_HAS_METADATA_SHIFT: u8 = 5;
/// TASK-687: bits 6–7 of the flag byte are reserved. Neither this codec nor
/// `python-rns` (`Resource.py:1307`) sets them, so a set bit names a meaning
/// this build does not know: the advertisement is refused, not read without it.
pub const ADV_FLAG_RESERVED_MASK: u8 = 0b1100_0000;

use thiserror::Error;

/// Nesting limit for `skip_value` (forward-compat) — DoS resistance
/// (the MSGR-EPHEMERAL E2 `MAX_SKIP_DEPTH` pattern).
const MAX_SKIP_DEPTH: u32 = 32;

/// Error of the Resource advertisement codec (msgpack subset).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ResourceCodecError {
    /// Truncated/broken msgpack buffer.
    #[error("truncated or malformed msgpack at offset {0}")]
    Truncated(usize),
    /// The root advertisement object is not a map.
    #[error("expected msgpack map, got prefix {0:#04x}")]
    NotAMap(u8),
    /// A required advertisement key is missing (`t/d/n/h/r/o/i/l/q/f/m`).
    #[error("missing required advertisement key '{0}'")]
    MissingKey(char),
    /// The key's value has the wrong msgpack type.
    #[error("wrong msgpack type for key '{0}'")]
    WrongType(char),
    /// The integer does not fit in u64 or is negative (adv fields are ≥0).
    #[error("integer out of range / negative")]
    IntRange,
    /// The nesting limit on skip was exceeded (forward-compat DoS guard).
    #[error("skip depth exceeded")]
    SkipDepth,
    /// TASK-687: the flag byte sets a reserved bit ([`ADV_FLAG_RESERVED_MASK`]).
    #[error("reserved advertisement flag bits in {0:#04x}")]
    ReservedFlags(u8),
}

// ───────────────── umsgpack-subset writer (Python-3 path) ──────────
// Transcript of `RNS/vendor/umsgpack.py` (`compatibility=False`):
//   _pack_integer (obj>=0): <128 fixint | <2^8 0xcc | <2^16 0xcd |
//                           <2^32 0xce | <2^64 0xcf  (BE)
//   _pack_binary: <2^8 0xc4 | <2^16 0xc5 | <2^32 0xc6  (NO fixstr —
//                 even empty bytes = 0xc4 0x00)
//   _pack_string: len<32 → 0xa0|len (fixstr) — 1-char keys
//   _pack_nil: 0xc0 ; _pack_map: len<16 → 0x80|len

fn mp_write_uint(out: &mut Vec<u8>, v: u64) {
    if v < 128 {
        out.push(v as u8);
    } else if v < 1 << 8 {
        out.push(0xcc);
        out.push(v as u8);
    } else if v < 1 << 16 {
        out.push(0xcd);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else if v < 1 << 32 {
        out.push(0xce);
        out.extend_from_slice(&(v as u32).to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn mp_write_bin(out: &mut Vec<u8>, b: &[u8]) {
    let n = b.len();
    if n < 1 << 8 {
        out.push(0xc4);
        out.push(n as u8);
    } else if n < 1 << 16 {
        out.push(0xc5);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(0xc6);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    out.extend_from_slice(b);
}

/// One-letter key → fixstr (`0xa0 | 1`).
fn mp_write_key(out: &mut Vec<u8>, k: char) {
    out.push(0xa0 | 1);
    out.push(k as u8);
}

fn mp_write_nil(out: &mut Vec<u8>) {
    out.push(0xc0);
}

// ───────────────── umsgpack-subset reader (tolerant) ──────────────

struct Cur<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn u8(&mut self) -> Result<u8, ResourceCodecError> {
        let v = *self
            .b
            .get(self.i)
            .ok_or(ResourceCodecError::Truncated(self.i))?;
        self.i += 1;
        Ok(v)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ResourceCodecError> {
        let end = self
            .i
            .checked_add(n)
            .ok_or(ResourceCodecError::Truncated(self.i))?;
        let s = self
            .b
            .get(self.i..end)
            .ok_or(ResourceCodecError::Truncated(self.i))?;
        self.i = end;
        Ok(s)
    }

    fn be(&mut self, n: usize) -> Result<u64, ResourceCodecError> {
        let mut v = 0u64;
        for &x in self.take(n)? {
            v = (v << 8) | x as u64;
        }
        Ok(v)
    }

    /// Map length from the prefix (fixmap / map16 / map32).
    fn read_map_len(&mut self) -> Result<usize, ResourceCodecError> {
        let p = self.u8()?;
        match p {
            0x80..=0x8f => Ok((p & 0x0f) as usize),
            0xde => Ok(self.be(2)? as usize),
            0xdf => Ok(self.be(4)? as usize),
            _ => Err(ResourceCodecError::NotAMap(p)),
        }
    }

    /// Read a 1-character string key; a non-str → None (skip case).
    fn read_key(&mut self) -> Result<Option<char>, ResourceCodecError> {
        let p = self.u8()?;
        let len = match p {
            0xa0..=0xbf => (p & 0x1f) as usize,
            0xd9 => self.u8()? as usize,
            0xda => self.be(2)? as usize,
            0xdb => self.be(4)? as usize,
            _ => {
                // Key is not a string — roll back 1 byte, skip entirely.
                self.i -= 1;
                return Ok(None);
            }
        };
        let s = self.take(len)?;
        Ok(if len == 1 { Some(s[0] as char) } else { None })
    }

    fn read_uint(&mut self) -> Result<u64, ResourceCodecError> {
        let p = self.u8()?;
        match p {
            0x00..=0x7f => Ok(p as u64),
            0xcc => Ok(self.u8()? as u64),
            0xcd => self.be(2),
            0xce => self.be(4),
            0xcf => self.be(8),
            _ => Err(ResourceCodecError::IntRange),
        }
    }

    fn read_bin(&mut self) -> Result<Vec<u8>, ResourceCodecError> {
        let p = self.u8()?;
        let len = match p {
            0xc4 => self.u8()? as usize,
            0xc5 => self.be(2)? as usize,
            0xc6 => self.be(4)? as usize,
            _ => return Err(ResourceCodecError::IntRange),
        };
        Ok(self.take(len)?.to_vec())
    }

    fn peek(&self) -> Result<u8, ResourceCodecError> {
        self.b
            .get(self.i)
            .copied()
            .ok_or(ResourceCodecError::Truncated(self.i))
    }

    /// Generic skip of any msgpack value (forward-compat: a foreign
    /// RNS client may have appended keys). Depth-bounded (DoS guard).
    fn skip_value(&mut self, depth: u32) -> Result<(), ResourceCodecError> {
        if depth > MAX_SKIP_DEPTH {
            return Err(ResourceCodecError::SkipDepth);
        }
        let p = self.u8()?;
        match p {
            0x00..=0x7f | 0xe0..=0xff | 0xc0 | 0xc2 | 0xc3 => Ok(()), // fixint/nil/bool
            0xcc | 0xd0 => {
                self.u8()?;
                Ok(())
            }
            0xcd | 0xd1 => {
                self.take(2)?;
                Ok(())
            }
            0xce | 0xd2 | 0xca => {
                self.take(4)?;
                Ok(())
            }
            0xcf | 0xd3 | 0xcb => {
                self.take(8)?;
                Ok(())
            }
            0xa0..=0xbf => {
                self.take((p & 0x1f) as usize)?;
                Ok(())
            }
            0xd9 | 0xc4 => {
                let n = self.u8()? as usize;
                self.take(n)?;
                Ok(())
            }
            0xda | 0xc5 => {
                let n = self.be(2)? as usize;
                self.take(n)?;
                Ok(())
            }
            0xdb | 0xc6 => {
                let n = self.be(4)? as usize;
                self.take(n)?;
                Ok(())
            }
            0x90..=0x9f => {
                for _ in 0..(p & 0x0f) {
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            0xdc => {
                let n = self.be(2)?;
                for _ in 0..n {
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            0x80..=0x8f => {
                for _ in 0..(p & 0x0f) {
                    self.skip_value(depth + 1)?;
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            0xde => {
                let n = self.be(2)?;
                for _ in 0..n {
                    self.skip_value(depth + 1)?;
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            _ => Err(ResourceCodecError::Truncated(self.i)),
        }
    }
}

/// `f = x<<5 | p<<4 | u<<3 | s<<2 | c<<1 | e` (`Resource.py:1307`).
pub fn compose_adv_flags(e: bool, c: bool, s: bool, u: bool, p: bool, x: bool) -> u8 {
    (e as u8) << ADV_FLAG_ENCRYPTED_SHIFT
        | (c as u8) << ADV_FLAG_COMPRESSED_SHIFT
        | (s as u8) << ADV_FLAG_SPLIT_SHIFT
        | (u as u8) << ADV_FLAG_IS_REQUEST_SHIFT
        | (p as u8) << ADV_FLAG_IS_RESPONSE_SHIFT
        | (x as u8) << ADV_FLAG_HAS_METADATA_SHIFT
}

/// Inverse of `compose_adv_flags`: `(e,c,s,u,p,x)` from `f`
/// (`Resource.py:1374-1379`: `(f>>n)&1`).
pub fn decompose_adv_flags(f: u8) -> (bool, bool, bool, bool, bool, bool) {
    let bit = |sh: u8| (f >> sh) & 1 == 1;
    (
        bit(ADV_FLAG_ENCRYPTED_SHIFT),
        bit(ADV_FLAG_COMPRESSED_SHIFT),
        bit(ADV_FLAG_SPLIT_SHIFT),
        bit(ADV_FLAG_IS_REQUEST_SHIFT),
        bit(ADV_FLAG_IS_RESPONSE_SHIFT),
        bit(ADV_FLAG_HAS_METADATA_SHIFT),
    )
}

/// `ResourceAdvertisement` — umsgpack dict, travels in the packet
/// `context=RESOURCE_ADV` (0x02). Reference: `Resource.py:1234-1381`.
/// `context=RESOURCE_ADV` (0x02). Reference: `Resource.py:1234-1381`.
///
/// The fields are the dict keys in **insertion order** (umsgpack packs
/// `dict.items()` as is — the order is critical for byte-exact output):
/// `t,d,n,h,r,o,i,l,q,f,m`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceAdvertisement {
    /// `t` — transfer size (length of the encrypted stream).
    pub t: u64,
    /// `d` — total uncompressed data size.
    pub d: u64,
    /// `n` — total number of parts (NOT the segment slice).
    pub n: u64,
    /// `h` — resource hash (`full_hash(data+random_hash)`, 32B).
    pub h: Vec<u8>,
    /// `r` — random hash (`get_random_hash()[:4]`).
    pub r: Vec<u8>,
    /// `o` — original (first-segment) hash.
    pub o: Vec<u8>,
    /// `i` — segment index (1-based).
    pub i: u64,
    /// `l` — total segments.
    pub l: u64,
    /// `q` — request id (None or bytes).
    pub q: Option<Vec<u8>>,
    /// `f` — flag-byte (`compose_adv_flags`).
    pub f: u8,
    /// `m` — the **full** hashmap (`n*MAPHASH_LEN` bytes); `pack(segment)`
    /// slices it by `HASHMAP_MAX_LEN` itself.
    pub m: Vec<u8>,
}

impl ResourceAdvertisement {
    /// Serialize segment `segment` (0-based) — an exact copy of
    /// `ResourceAdvertisement.pack(segment)`: it emits the **full** `n`,
    /// but `m` = the slice `[seg*HASHMAP_MAX_LEN .. min((seg+1)*HML, n)]`
    /// (`MAPHASH_LEN` bytes per part). Dict order `t,d,n,h,r,o,i,l,q,f,m`.
    pub fn pack(&self, segment: usize) -> Vec<u8> {
        let hashmap_start = segment * HASHMAP_MAX_LEN;
        let hashmap_end = ((segment + 1) * HASHMAP_MAX_LEN).min(self.n as usize);
        // python: hashmap += self.m[i*4:(i+1)*4] for i in [start,end)
        let (bs, be) = if hashmap_start >= hashmap_end {
            (0, 0)
        } else {
            (
                (hashmap_start * MAPHASH_LEN).min(self.m.len()),
                (hashmap_end * MAPHASH_LEN).min(self.m.len()),
            )
        };
        let hashmap = &self.m[bs..be];

        let mut out = Vec::with_capacity(64 + hashmap.len());
        out.push(0x80 | 11); // fixmap, 11 entries
        mp_write_key(&mut out, 't');
        mp_write_uint(&mut out, self.t);
        mp_write_key(&mut out, 'd');
        mp_write_uint(&mut out, self.d);
        mp_write_key(&mut out, 'n');
        mp_write_uint(&mut out, self.n);
        mp_write_key(&mut out, 'h');
        mp_write_bin(&mut out, &self.h);
        mp_write_key(&mut out, 'r');
        mp_write_bin(&mut out, &self.r);
        mp_write_key(&mut out, 'o');
        mp_write_bin(&mut out, &self.o);
        mp_write_key(&mut out, 'i');
        mp_write_uint(&mut out, self.i);
        mp_write_key(&mut out, 'l');
        mp_write_uint(&mut out, self.l);
        mp_write_key(&mut out, 'q');
        match &self.q {
            Some(q) => mp_write_bin(&mut out, q),
            None => mp_write_nil(&mut out),
        }
        mp_write_key(&mut out, 'f');
        mp_write_uint(&mut out, self.f as u64);
        mp_write_key(&mut out, 'm');
        mp_write_bin(&mut out, hashmap);
        out
    }

    /// Deserialize (`ResourceAdvertisement.unpack`). The key order is NOT
    /// important; unknown keys (forward-compat: a foreign RNS) go through
    /// `skip_value` (depth-bounded). A missing required key = `MissingKey`
    /// (python: `KeyError` → drop the resource).
    pub fn unpack(data: &[u8]) -> Result<Self, ResourceCodecError> {
        let mut c = Cur { b: data, i: 0 };
        let entries = c.read_map_len()?;

        let mut t = None;
        let mut d = None;
        let mut n = None;
        let mut h = None;
        let mut r = None;
        let mut o = None;
        let mut i_seg = None;
        let mut l = None;
        let mut q: Option<Option<Vec<u8>>> = None;
        let mut f = None;
        let mut m = None;

        for _ in 0..entries {
            match c.read_key()? {
                Some('t') => t = Some(c.read_uint()?),
                Some('d') => d = Some(c.read_uint()?),
                Some('n') => n = Some(c.read_uint()?),
                Some('h') => h = Some(c.read_bin()?),
                Some('r') => r = Some(c.read_bin()?),
                Some('o') => o = Some(c.read_bin()?),
                Some('i') => i_seg = Some(c.read_uint()?),
                Some('l') => l = Some(c.read_uint()?),
                Some('q') => {
                    if c.peek()? == 0xc0 {
                        c.u8()?;
                        q = Some(None);
                    } else {
                        q = Some(Some(c.read_bin()?));
                    }
                }
                Some('f') => f = Some(c.read_uint()?),
                Some('m') => m = Some(c.read_bin()?),
                Some(_) | None => c.skip_value(0)?, // unknown key or non-str
            }
        }

        let f = u8::try_from(f.ok_or(ResourceCodecError::MissingKey('f'))?)
            .map_err(|_| ResourceCodecError::WrongType('f'))?;
        if f & ADV_FLAG_RESERVED_MASK != 0 {
            return Err(ResourceCodecError::ReservedFlags(f));
        }
        Ok(ResourceAdvertisement {
            t: t.ok_or(ResourceCodecError::MissingKey('t'))?,
            d: d.ok_or(ResourceCodecError::MissingKey('d'))?,
            n: n.ok_or(ResourceCodecError::MissingKey('n'))?,
            h: h.ok_or(ResourceCodecError::MissingKey('h'))?,
            r: r.ok_or(ResourceCodecError::MissingKey('r'))?,
            o: o.ok_or(ResourceCodecError::MissingKey('o'))?,
            i: i_seg.ok_or(ResourceCodecError::MissingKey('i'))?,
            l: l.ok_or(ResourceCodecError::MissingKey('l'))?,
            q: q.ok_or(ResourceCodecError::MissingKey('q'))?,
            f,
            m: m.ok_or(ResourceCodecError::MissingKey('m'))?,
        })
    }

    /// `(e,c,s,u,p,x)` from `self.f` (`decompose_adv_flags`).
    pub fn flags(&self) -> (bool, bool, bool, bool, bool, bool) {
        decompose_adv_flags(self.f)
    }
}

/// Length of `Identity.HASHLENGTH//8` (full_hash, SHA-256) — 32 bytes.
/// The Resource `hash`/`proof`/`req` fields use exactly this.
pub const RESOURCE_HASH_LEN: usize = 32;

// ───────── 5 small Resource payloads (Resource.py, transcript) ─────
// The packet bodies travel as the `data` of a packet with the matching context byte
// (encrypted with the link session key — not here). Reference in each fn.

/// `RESOURCE_REQ` payload (`request_next`, `Resource.py:959-966`):
/// `[exhausted] (+ last_map_hash[4] if exhausted) + hash[32] +
/// requested_hashes` (k×`MAPHASH_LEN`). `exhausted` ∈
/// {`HASHMAP_IS_NOT_EXHAUSTED`=0x00, `HASHMAP_IS_EXHAUSTED`=0xFF}.
pub fn pack_resource_req(
    exhausted: u8,
    last_map_hash: Option<&[u8; MAPHASH_LEN]>,
    hash: &[u8],
    requested_hashes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + MAPHASH_LEN + hash.len() + requested_hashes.len());
    out.push(exhausted);
    if let Some(lmh) = last_map_hash {
        out.extend_from_slice(lmh);
    }
    out.extend_from_slice(hash);
    out.extend_from_slice(requested_hashes);
    out
}

/// Decoded `RESOURCE_REQ` (`unpack_resource_req`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceReq {
    /// `data[0] == HASHMAP_IS_EXHAUSTED` — the receiver needs an HMU.
    pub wants_more_hashmap: bool,
    /// `last_map_hash[MAPHASH_LEN]` (present only when exhausted).
    pub last_map_hash: Option<[u8; MAPHASH_LEN]>,
    /// Resource-`hash` (32B).
    pub hash: Vec<u8>,
    /// Requested map hashes (k×`MAPHASH_LEN`).
    pub requested_hashes: Vec<u8>,
}

/// Decode `RESOURCE_REQ` → [`ResourceReq`]. Mirror of `request()`
/// `Resource.py:994-997`: `pad = 1+MAPHASH_LEN` if `data[0]==0xFF`,
/// otherwise `1`; `hash = data[pad..pad+32]`; `requested = data[pad+32..]`.
pub fn unpack_resource_req(data: &[u8]) -> Result<ResourceReq, ResourceCodecError> {
    let flag = *data.first().ok_or(ResourceCodecError::Truncated(0))?;
    let wants_more = flag == HASHMAP_IS_EXHAUSTED;
    let (pad, lmh) = if wants_more {
        let s = data
            .get(1..1 + MAPHASH_LEN)
            .ok_or(ResourceCodecError::Truncated(1))?;
        let mut a = [0u8; MAPHASH_LEN];
        a.copy_from_slice(s);
        (1 + MAPHASH_LEN, Some(a))
    } else {
        (1, None)
    };
    let hash = data
        .get(pad..pad + RESOURCE_HASH_LEN)
        .ok_or(ResourceCodecError::Truncated(pad))?
        .to_vec();
    let requested = data
        .get(pad + RESOURCE_HASH_LEN..)
        .ok_or(ResourceCodecError::Truncated(pad + RESOURCE_HASH_LEN))?
        .to_vec();
    Ok(ResourceReq {
        wants_more_hashmap: wants_more,
        last_map_hash: lmh,
        hash,
        requested_hashes: requested,
    })
}

/// `RESOURCE_HMU` payload (`request()`, `Resource.py:1055-1056`):
/// `hash[32] + umsgpack([segment:int, hashmap:bin])`. The msgpack array
/// = fixarray (`0x90|2`) + uint + bin (subset encoder, as for adv).
pub fn pack_resource_hmu(hash: &[u8], segment: u64, hashmap: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hash.len() + 8 + hashmap.len());
    out.extend_from_slice(hash);
    out.push(0x90 | 2); // fixarray, 2 elements
    mp_write_uint(&mut out, segment);
    mp_write_bin(&mut out, hashmap);
    out
}

/// Decode `RESOURCE_HMU` → `(hash[32], segment, hashmap)`. Mirror of
/// `hashmap_update_packet` `Resource.py:488`: `umsgpack.unpackb(
/// plaintext[32:])` → `[segment, hashmap]`.
pub fn unpack_resource_hmu(data: &[u8]) -> Result<(Vec<u8>, u64, Vec<u8>), ResourceCodecError> {
    let hash = data
        .get(..RESOURCE_HASH_LEN)
        .ok_or(ResourceCodecError::Truncated(0))?
        .to_vec();
    let mut c = Cur {
        b: data,
        i: RESOURCE_HASH_LEN,
    };
    let p = c.u8()?;
    let arr_len = match p {
        0x90..=0x9f => (p & 0x0f) as usize,
        0xdc => c.be(2)? as usize,
        0xdd => c.be(4)? as usize,
        _ => return Err(ResourceCodecError::NotAMap(p)),
    };
    if arr_len != 2 {
        return Err(ResourceCodecError::WrongType('m'));
    }
    let segment = c.read_uint()?;
    let hashmap = c.read_bin()?;
    Ok((hash, segment, hashmap))
}

/// `RESOURCE_PRF` payload (`prove`, `Resource.py:755-757`):
/// `hash[32] + proof[32]`, where `proof = full_hash(data + hash)`.
pub fn pack_resource_proof(hash: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hash.len() + proof.len());
    out.extend_from_slice(hash);
    out.extend_from_slice(proof);
    out
}

/// `RESOURCE_ICL`/`RESOURCE_RCL` payload — a bare `hash[32]`
/// (`Resource.py:1091` initiator cancel / `:159-160` reject).
pub fn pack_resource_cancel(hash: &[u8]) -> Vec<u8> {
    hash.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_compose_decompose_roundtrip() {
        for f in 0u8..64 {
            let (e, c, s, u, p, x) = decompose_adv_flags(f);
            assert_eq!(compose_adv_flags(e, c, s, u, p, x), f);
        }
        // Spot check: `Resource.py:1307` example — encrypted+compressed.
        assert_eq!(
            compose_adv_flags(true, true, false, false, false, false),
            0b11
        );
        assert_eq!(
            compose_adv_flags(false, false, false, false, false, true),
            0b100000
        );
    }

    #[test]
    fn pack_unpack_roundtrip_q_none_and_some() {
        let adv = ResourceAdvertisement {
            t: 300,
            d: 70000,
            n: 2,
            h: vec![0xAB; 32],
            r: vec![0x01, 0x02, 0x03, 0x04],
            o: vec![0xCD; 32],
            i: 1,
            l: 1,
            q: None,
            f: compose_adv_flags(true, true, false, false, false, false),
            m: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44],
        };
        let packed = adv.pack(0);
        // map11 header + 11 fixstr keys.
        assert_eq!(packed[0], 0x8b);
        let back = ResourceAdvertisement::unpack(&packed).unwrap();
        assert_eq!(back, adv);
        assert_eq!(back.flags(), (true, true, false, false, false, false));

        let adv2 = ResourceAdvertisement {
            q: Some(vec![0xFE; 16]),
            f: compose_adv_flags(true, false, true, true, false, true),
            ..adv.clone()
        };
        let back2 = ResourceAdvertisement::unpack(&adv2.pack(0)).unwrap();
        assert_eq!(back2, adv2);
    }

    #[test]
    fn unpack_tolerates_unknown_trailing_key() {
        // Take a valid adv and add a 12th key "z":42 (forward-compat).
        let adv = ResourceAdvertisement {
            t: 1,
            d: 1,
            n: 0,
            h: vec![],
            r: vec![],
            o: vec![],
            i: 1,
            l: 1,
            q: None,
            f: 1,
            m: vec![],
        };
        let mut buf = adv.pack(0);
        buf[0] = 0x80 | 12; // declare 12 entries
        buf.push(0xa0 | 1);
        buf.push(b'z'); // key "z"
        buf.push(42); // fixint 42
        let back = ResourceAdvertisement::unpack(&buf).unwrap();
        assert_eq!(back, adv);
    }

    #[test]
    fn req_payload_roundtrip_both_branches() {
        let hash = vec![0xAB; RESOURCE_HASH_LEN];
        let reqh = vec![1, 2, 3, 4, 5, 6, 7, 8]; // 2 map hashes
                                                 // not-exhausted: no last_map_hash, pad=1
        let p = pack_resource_req(HASHMAP_IS_NOT_EXHAUSTED, None, &hash, &reqh);
        assert_eq!(p[0], 0x00);
        let r = unpack_resource_req(&p).unwrap();
        assert!(!r.wants_more_hashmap);
        assert_eq!(r.last_map_hash, None);
        assert_eq!(r.hash, hash);
        assert_eq!(r.requested_hashes, reqh);
        // exhausted: +last_map_hash[4], pad=5
        let lmh_in = [0xDE, 0xAD, 0xBE, 0xEF];
        let p2 = pack_resource_req(HASHMAP_IS_EXHAUSTED, Some(&lmh_in), &hash, &reqh);
        assert_eq!(p2[0], 0xFF);
        let r2 = unpack_resource_req(&p2).unwrap();
        assert!(r2.wants_more_hashmap);
        assert_eq!(r2.last_map_hash, Some(lmh_in));
        assert_eq!(r2.hash, hash);
        assert_eq!(r2.requested_hashes, reqh);
    }

    #[test]
    fn hmu_payload_roundtrip() {
        let hash = vec![0x11; RESOURCE_HASH_LEN];
        let hashmap = vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x01];
        let p = pack_resource_hmu(&hash, 3, &hashmap);
        // hash[32] + 0x92 (fixarray2) + 0x03 (fixint seg) + bin8 hashmap
        assert_eq!(&p[..32], &hash[..]);
        assert_eq!(p[32], 0x92);
        assert_eq!(p[33], 0x03);
        let (h, seg, hm) = unpack_resource_hmu(&p).unwrap();
        assert_eq!(h, hash);
        assert_eq!(seg, 3);
        assert_eq!(hm, hashmap);
    }

    #[test]
    fn proof_and_cancel_payloads() {
        let hash = vec![0x22; RESOURCE_HASH_LEN];
        let proof = vec![0x33; RESOURCE_HASH_LEN];
        let pr = pack_resource_proof(&hash, &proof);
        assert_eq!(pr.len(), 64);
        assert_eq!(&pr[..32], &hash[..]);
        assert_eq!(&pr[32..], &proof[..]);
        assert_eq!(pack_resource_cancel(&hash), hash);
    }

    /// TASK-687: every value of the advertisement flags byte either decodes
    /// into flags that compose back into the same byte, or is refused.
    // The examined counts are printed: a zero reads with what was examined.
    #[allow(clippy::print_stdout)]
    #[test]
    fn every_resource_flag_byte_is_known_or_refused() {
        let base = ResourceAdvertisement {
            t: 1,
            d: 1,
            n: 0,
            h: vec![],
            r: vec![],
            o: vec![],
            i: 1,
            l: 1,
            q: None,
            f: 0,
            m: vec![],
        };
        let (mut known, mut refused, mut misread) = (0usize, 0usize, Vec::new());
        for f in 0u8..=255 {
            let adv = ResourceAdvertisement { f, ..base.clone() };
            match ResourceAdvertisement::unpack(&adv.pack(0)) {
                Ok(back) => {
                    let (e, c, s, u, p, x) = back.flags();
                    if compose_adv_flags(e, c, s, u, p, x) == f {
                        known += 1;
                    } else {
                        misread.push(f);
                    }
                }
                Err(e) => {
                    assert_eq!(e, ResourceCodecError::ReservedFlags(f));
                    assert_ne!(f & ADV_FLAG_RESERVED_MASK, 0, "refused a known byte");
                    refused += 1;
                }
            }
        }
        println!(
            "flag bytes examined: 256, known: {known}, refused: {refused}, misread: {}",
            misread.len()
        );
        assert_eq!(
            known + refused + misread.len(),
            256,
            "enumeration incomplete"
        );
        assert!(misread.is_empty(), "misread flag bytes: {misread:02x?}");
        assert_eq!((known, refused), (64, 192));
    }

    #[test]
    fn unpack_missing_required_key_errors() {
        let adv = ResourceAdvertisement {
            t: 1,
            d: 1,
            n: 0,
            h: vec![],
            r: vec![],
            o: vec![],
            i: 1,
            l: 1,
            q: None,
            f: 1,
            m: vec![],
        };
        let mut buf = adv.pack(0);
        buf[0] = 0x80 | 10; // "forgot" the last key m
        let err = ResourceAdvertisement::unpack(&buf).unwrap_err();
        assert_eq!(err, ResourceCodecError::MissingKey('m'));
    }
}
