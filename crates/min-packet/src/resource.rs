// SPDX-License-Identifier: Apache-2.0
//! Resource wire-codec (RNS-Шаг RES). Reference: `python-rns/RNS/Resource.py`.
//!
//! `Resource` передаёт произвольный объём данных поверх Link: нарезка на
//! part'ы (`context=RESOURCE` 0x01), `ResourceAdvertisement` (умsgpack-дикт,
//! `context=RESOURCE_ADV` 0x02), запрос part'ов (`RESOURCE_REQ` 0x03),
//! hashmap-update (`RESOURCE_HMU` 0x04), proof (`RESOURCE_PRF` 0x05), отмены
//! инициатором/получателем (`RESOURCE_ICL` 0x06 / `RESOURCE_RCL` 0x07).
//!
//! Слой-разделение (зеркало `channel`↔`min-channel`): здесь — **wire-codec
//! константы и framing** (нижний слой, min-packet); state-machine
//! (window/retry/watchdog/segmentation) — крейт `min-resource`.
//!
//! Якоря выведены из `python-rns` константно (НЕ runtime — урок
//! `MAX_DATA_LEN` Buffer S4b: детерминизм нарезки).
//!
//! R0 (context-байты + якоря) и R1 (кодек) оба поставлены — они ниже в этом
//! же файле. `ResourceAdvertisement::{pack,unpack}` сверены byte-exact с
//! РЕАЛЬНЫМ python-rns 1.2.5 (`tests/interop/resource_vectors.json`,
//! тесты в `tests/resource_compat.rs`); golden'ы есть у ADV (wire + flags),
//! REQ и HMU. У PRF/ICL/RCL кодек pack-only и без golden'а — payload там
//! `hash ‖ proof` / голый `hash`, разбор делает получатель Link'а.

/// `Packet.RESOURCE` — part потока Resource. (`Resource.py` →
/// `RNS.Packet(link, data, context=RNS.Packet.RESOURCE)`.)
pub const RESOURCE_CONTEXT: u8 = 0x01;
/// `Packet.RESOURCE_ADV` — `ResourceAdvertisement` (umsgpack-дикт).
pub const RESOURCE_ADV_CONTEXT: u8 = 0x02;
/// `Packet.RESOURCE_REQ` — запрос недостающих part'ов получателем.
pub const RESOURCE_REQ_CONTEXT: u8 = 0x03;
/// `Packet.RESOURCE_HMU` — hashmap-update (продолжение карты хешей).
pub const RESOURCE_HMU_CONTEXT: u8 = 0x04;
/// `Packet.RESOURCE_PRF` — proof завершения (`packet_type=PROOF`).
pub const RESOURCE_PRF_CONTEXT: u8 = 0x05;
/// `Packet.RESOURCE_ICL` — отмена инициатором (initiator cancel).
pub const RESOURCE_ICL_CONTEXT: u8 = 0x06;
/// `Packet.RESOURCE_RCL` — отмена/reject получателем (receiver cancel).
pub const RESOURCE_RCL_CONTEXT: u8 = 0x07;

/// `Resource.MAPHASH_LEN` — длина map-хеша part'а (`get_map_hash` =
/// `full_hash(data+random_hash)[:4]`).
pub const MAPHASH_LEN: usize = 4;

/// `Resource.HASHMAP_IS_NOT_EXHAUSTED` — сентинел-байт `request_data[0]`
/// в `RESOURCE_REQ`: hashmap получателя ещё содержит хеши (`:139`).
pub const HASHMAP_IS_NOT_EXHAUSTED: u8 = 0x00;
/// `Resource.HASHMAP_IS_EXHAUSTED` — hashmap исчерпан, нужен HMU
/// (`:140`); следом в payload идёт `last_map_hash[MAPHASH_LEN]`.
pub const HASHMAP_IS_EXHAUSTED: u8 = 0xFF;

/// `Resource.RANDOM_HASH_SIZE` — префикс случайного хеша перед телом
/// (`data = get_random_hash()[:4] + payload`).
pub const RANDOM_HASH_SIZE: usize = 4;

/// `ResourceAdvertisement.OVERHEAD` — резерв под не-`m` поля
/// advertisement-дикта при расчёте `HASHMAP_MAX_LEN`.
pub const ADV_OVERHEAD: usize = 134;

/// `ResourceAdvertisement.HASHMAP_MAX_LEN` =
/// `floor((Link.MDU - OVERHEAD) / MAPHASH_LEN)`.
/// Запинено константно: `floor((431 - 134) / 4) = 74`.
///
/// **431 здесь — RNS-овский `Link.MDU`, и это НЕ опечатка.** Число живёт на
/// проводе: `HASHMAP_MAX_LEN` определяет размер поля advertisement'а и
/// запинено против python-rns (`resource_compat.rs`). Наш собственный
/// `SDU` с `PKT-F12b` равен `mtu::LINK_MDU` = 414, но пересчитывать по нему
/// ЭТУ константу нельзя — сломается interop. Связи между ними нет: тут
/// литерал, деривация приведена как справка о происхождении.
pub const HASHMAP_MAX_LEN: usize = 74;

/// `ResourceAdvertisement.COLLISION_GUARD_SIZE` =
/// `2*Resource.WINDOW_MAX + HASHMAP_MAX_LEN` = `2*75 + 74 = 224`.
pub const COLLISION_GUARD_SIZE: usize = 224;

// --- ResourceAdvertisement flag-byte layout (`Resource.py:1307`) ---
// `f = 0x00 | x<<5 | p<<4 | u<<3 | s<<2 | c<<1 | e`
// e=encrypted, c=compressed, s=split, u=is_request, p=is_response,
// x=has_metadata. Распаковка зеркальна (`unpack`: `(f>>n)&1`).
/// Бит `e` — encrypted (позиция 0).
pub const ADV_FLAG_ENCRYPTED_SHIFT: u8 = 0;
/// Бит `c` — compressed (позиция 1).
pub const ADV_FLAG_COMPRESSED_SHIFT: u8 = 1;
/// Бит `s` — split (позиция 2).
pub const ADV_FLAG_SPLIT_SHIFT: u8 = 2;
/// Бит `u` — is_request (позиция 3).
pub const ADV_FLAG_IS_REQUEST_SHIFT: u8 = 3;
/// Бит `p` — is_response (позиция 4).
pub const ADV_FLAG_IS_RESPONSE_SHIFT: u8 = 4;
/// Бит `x` — has_metadata (позиция 5).
pub const ADV_FLAG_HAS_METADATA_SHIFT: u8 = 5;

use thiserror::Error;

/// Лимит вложенности при `skip_value` (forward-compat) — DoS-резист
/// (паттерн MSGR-EPHEMERAL E2 `MAX_SKIP_DEPTH`).
const MAX_SKIP_DEPTH: u32 = 32;

/// Ошибка кодека Resource-advertisement (msgpack-subset).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ResourceCodecError {
    /// Усечённый/битый msgpack-буфер.
    #[error("truncated or malformed msgpack at offset {0}")]
    Truncated(usize),
    /// Корневой объект advertisement — не map.
    #[error("expected msgpack map, got prefix {0:#04x}")]
    NotAMap(u8),
    /// Отсутствует обязательный ключ advertisement (`t/d/n/h/r/o/i/l/q/f/m`).
    #[error("missing required advertisement key '{0}'")]
    MissingKey(char),
    /// Значение ключа имеет неверный msgpack-тип.
    #[error("wrong msgpack type for key '{0}'")]
    WrongType(char),
    /// Целое не помещается в u64 либо отрицательное (adv-поля ≥0).
    #[error("integer out of range / negative")]
    IntRange,
    /// Превышен лимит вложенности при skip (forward-compat DoS-guard).
    #[error("skip depth exceeded")]
    SkipDepth,
}

// ───────────────── umsgpack-subset writer (Python-3 path) ──────────
// Транскрипт `RNS/vendor/umsgpack.py` (`compatibility=False`):
//   _pack_integer (obj>=0): <128 fixint | <2^8 0xcc | <2^16 0xcd |
//                           <2^32 0xce | <2^64 0xcf  (BE)
//   _pack_binary: <2^8 0xc4 | <2^16 0xc5 | <2^32 0xc6  (НЕТ fixstr —
//                 даже пустые bytes = 0xc4 0x00)
//   _pack_string: len<32 → 0xa0|len (fixstr) — ключи 1-симв.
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

/// Однобуквенный ключ → fixstr (`0xa0 | 1`).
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

    /// Длина map по prefix (fixmap / map16 / map32).
    fn read_map_len(&mut self) -> Result<usize, ResourceCodecError> {
        let p = self.u8()?;
        match p {
            0x80..=0x8f => Ok((p & 0x0f) as usize),
            0xde => Ok(self.be(2)? as usize),
            0xdf => Ok(self.be(4)? as usize),
            _ => Err(ResourceCodecError::NotAMap(p)),
        }
    }

    /// Прочитать 1-символьный строковый ключ; не-str → None (skip-кейс).
    fn read_key(&mut self) -> Result<Option<char>, ResourceCodecError> {
        let p = self.u8()?;
        let len = match p {
            0xa0..=0xbf => (p & 0x1f) as usize,
            0xd9 => self.u8()? as usize,
            0xda => self.be(2)? as usize,
            0xdb => self.be(4)? as usize,
            _ => {
                // Ключ не строка — откатываем 1 байт, skip целиком.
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

    /// Generic skip любого msgpack-значения (forward-compat: чужой
    /// RNS-клиент мог дописать ключи). Depth-bounded (DoS-guard).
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

/// Обратное `compose_adv_flags`: `(e,c,s,u,p,x)` из `f`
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

/// `ResourceAdvertisement` — umsgpack-дикт, едет в пакете
/// `context=RESOURCE_ADV` (0x02). Reference: `Resource.py:1234-1381`.
///
/// Поля = ключи дикта в **порядке вставки** (umsgpack пакует
/// `dict.items()` как есть — порядок критичен для byte-exact):
/// `t,d,n,h,r,o,i,l,q,f,m`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceAdvertisement {
    /// `t` — transfer size (длина зашифрованного потока).
    pub t: u64,
    /// `d` — total uncompressed data size.
    pub d: u64,
    /// `n` — общее число part'ов (НЕ срез сегмента).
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
    /// `q` — request id (None либо bytes).
    pub q: Option<Vec<u8>>,
    /// `f` — flag-byte (`compose_adv_flags`).
    pub f: u8,
    /// `m` — **полный** hashmap (`n*MAPHASH_LEN` байт); `pack(segment)`
    /// сам нарезает по `HASHMAP_MAX_LEN`.
    pub m: Vec<u8>,
}

impl ResourceAdvertisement {
    /// Сериализация сегмента `segment` (0-based) — точная копия
    /// `ResourceAdvertisement.pack(segment)`: emit'ит **полный** `n`,
    /// но `m` = срез `[seg*HASHMAP_MAX_LEN .. min((seg+1)*HML, n)]`
    /// (по `MAPHASH_LEN`-байт на part). Дикт-порядок `t,d,n,h,r,o,i,l,q,f,m`.
    pub fn pack(&self, segment: usize) -> Vec<u8> {
        let hashmap_start = segment * HASHMAP_MAX_LEN;
        let hashmap_end = ((segment + 1) * HASHMAP_MAX_LEN).min(self.n as usize);
        // python: hashmap += self.m[i*4:(i+1)*4] для i in [start,end)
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

    /// Десериализация (`ResourceAdvertisement.unpack`). Порядок ключей
    /// НЕ важен; неизвестные ключи (forward-compat: чужой RNS) —
    /// `skip_value` (depth-bound). Отсутствие обязательного ключа =
    /// `MissingKey` (python: `KeyError` → drop resource).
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
                Some(_) | None => c.skip_value(0)?, // unknown key либо не-str
            }
        }

        let f = u8::try_from(f.ok_or(ResourceCodecError::MissingKey('f'))?)
            .map_err(|_| ResourceCodecError::WrongType('f'))?;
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

    /// `(e,c,s,u,p,x)` из `self.f` (`decompose_adv_flags`).
    pub fn flags(&self) -> (bool, bool, bool, bool, bool, bool) {
        decompose_adv_flags(self.f)
    }
}

/// Длина `Identity.HASHLENGTH//8` (full_hash, SHA-256) — 32 байта.
/// Resource-`hash`/`proof`/`req`-поля используют именно её.
pub const RESOURCE_HASH_LEN: usize = 32;

// ───────── 5 малых Resource-payload (Resource.py, транскрипт) ─────
// Тела пакетов едут как `data` пакета с соответствующим context-байтом
// (шифруются link-session-key — не здесь). Reference в каждой fn.

/// `RESOURCE_REQ` payload (`request_next`, `Resource.py:959-966`):
/// `[exhausted] (+ last_map_hash[4] если exhausted) + hash[32] +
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

/// Декодированный `RESOURCE_REQ` (`unpack_resource_req`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceReq {
    /// `data[0] == HASHMAP_IS_EXHAUSTED` — получателю нужен HMU.
    pub wants_more_hashmap: bool,
    /// `last_map_hash[MAPHASH_LEN]` (присутствует только при exhausted).
    pub last_map_hash: Option<[u8; MAPHASH_LEN]>,
    /// Resource-`hash` (32B).
    pub hash: Vec<u8>,
    /// Запрошенные map-хеши (k×`MAPHASH_LEN`).
    pub requested_hashes: Vec<u8>,
}

/// Декод `RESOURCE_REQ` → [`ResourceReq`]. Mirror `request()`
/// `Resource.py:994-997`: `pad = 1+MAPHASH_LEN` если `data[0]==0xFF`
/// иначе `1`; `hash = data[pad..pad+32]`; `requested = data[pad+32..]`.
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
/// `hash[32] + umsgpack([segment:int, hashmap:bin])`. msgpack-array
/// = fixarray (`0x90|2`) + uint + bin (subset-энкодер, как adv).
pub fn pack_resource_hmu(hash: &[u8], segment: u64, hashmap: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hash.len() + 8 + hashmap.len());
    out.extend_from_slice(hash);
    out.push(0x90 | 2); // fixarray, 2 элемента
    mp_write_uint(&mut out, segment);
    mp_write_bin(&mut out, hashmap);
    out
}

/// Декод `RESOURCE_HMU` → `(hash[32], segment, hashmap)`. Mirror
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
/// `hash[32] + proof[32]`, где `proof = full_hash(data + hash)`.
pub fn pack_resource_proof(hash: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hash.len() + proof.len());
    out.extend_from_slice(hash);
    out.extend_from_slice(proof);
    out
}

/// `RESOURCE_ICL`/`RESOURCE_RCL` payload — голый `hash[32]`
/// (`Resource.py:1091` initiator-cancel / `:159-160` reject).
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
        // Точечно: `Resource.py:1307` пример — encrypted+compressed.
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
        // map11 header + 11 fixstr-ключей.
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
        // Берём валидный adv, добавляем 12-й ключ "z":42 (forward-compat).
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
        buf[0] = 0x80 | 12; // объявляем 12 entries
        buf.push(0xa0 | 1);
        buf.push(b'z'); // ключ "z"
        buf.push(42); // fixint 42
        let back = ResourceAdvertisement::unpack(&buf).unwrap();
        assert_eq!(back, adv);
    }

    #[test]
    fn req_payload_roundtrip_both_branches() {
        let hash = vec![0xAB; RESOURCE_HASH_LEN];
        let reqh = vec![1, 2, 3, 4, 5, 6, 7, 8]; // 2 map-hash'а
                                                 // not-exhausted: нет last_map_hash, pad=1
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
        buf[0] = 0x80 | 10; // «забыли» последний ключ m
        let err = ResourceAdvertisement::unpack(&buf).unwrap_err();
        assert_eq!(err, ResourceCodecError::MissingKey('m'));
    }
}
