// SPDX-License-Identifier: Apache-2.0
//! A-S1-persistence-shim · кодек snapshot'а MLS-state.
//!
//! Сериализует/десериализует `openmls_memory_storage::MemoryStorage::values`
//! (`HashMap<Vec<u8>, Vec<u8>>`) + credential-label + Ed25519-pubkey. Этого
//! достаточно для восстановления `Identity` и последующего `MlsGroup::load`.
//!
//! Формат (`b"mls-snap-v1\0"` + BE u32 длины):
//! ```text
//! magic        12 bytes  = b"mls-snap-v1\0"
//! label_len    u32 BE
//! label        label_len bytes
//! pub_key_len  u32 BE
//! pub_key      pub_key_len bytes
//! map_count    u32 BE
//! repeat map_count times:
//!   k_len      u32 BE
//!   k          k_len bytes
//!   v_len      u32 BE
//!   v          v_len bytes
//! ```
//!
//! Rollback-protection (monotonic version counter) живёт на min-store слое,
//! не здесь — кодек оперирует только raw bytes (advisor-санкц. границы).

use std::collections::HashMap;

use crate::{codec_err, RatchetError};

pub(crate) const MAGIC: &[u8; 12] = b"mls-snap-v1\0";

/// `WITH-CAPACITY-UNTRUSTED-N`: нижняя оценка размера одной записи карты —
/// два `u32`-префикса длины (ключ и значение), обе нулевой длины.
///
/// Служит границей для `with_capacity` при декодировании: `map_count` берётся
/// из blob'а и до цикла ничем не проверен, а больше `len / 8` записей в буфер
/// физически не влезает.
const MAP_REC_MIN_LEN: usize = 8;

/// Magic для self-contained Session snapshot (включает group_id + identity-state).
pub(crate) const SESSION_MAGIC: &[u8; 12] = b"mls-sess-v1\0";

/// Структура snapshot'а — внутренний контейнер между Identity и codec'ом.
pub(crate) struct Snapshot {
    pub label: Vec<u8>,
    pub pub_key: Vec<u8>,
    pub map: HashMap<Vec<u8>, Vec<u8>>,
}

/// Сериализация в bytes.
pub(crate) fn encode(snap: &Snapshot) -> Result<Vec<u8>, RatchetError> {
    let mut out = Vec::with_capacity(
        MAGIC.len()
            + 4
            + snap.label.len()
            + 4
            + snap.pub_key.len()
            + 4
            + snap
                .map
                .iter()
                .map(|(k, v)| 8 + k.len() + v.len())
                .sum::<usize>(),
    );
    out.extend_from_slice(MAGIC);
    push_len_prefixed(&mut out, &snap.label)?;
    push_len_prefixed(&mut out, &snap.pub_key)?;
    push_u32(&mut out, u32_from(snap.map.len())?);

    // Сортируем по ключу — детерминизм round-trip (тест требует byte-equal
    // при двойной сериализации).
    let mut entries: Vec<(&Vec<u8>, &Vec<u8>)> = snap.map.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v) in entries {
        push_len_prefixed(&mut out, k)?;
        push_len_prefixed(&mut out, v)?;
    }
    Ok(out)
}

/// Десериализация из bytes — все проверки строгие (truncated/magic → Err).
pub(crate) fn decode(bytes: &[u8]) -> Result<Snapshot, RatchetError> {
    let mut cur = Cursor::new(bytes);
    let magic = cur.take(MAGIC.len())?;
    if magic != MAGIC {
        return Err(codec_err("mls-snapshot: magic mismatch"));
    }
    let label = read_len_prefixed(&mut cur)?;
    let pub_key = read_len_prefixed(&mut cur)?;
    let map_count = cur.read_u32()? as usize;
    // `WITH-CAPACITY-UNTRUSTED-N`: `map_count` приезжает из blob'а и до цикла
    // ничем не проверен. Без нижней оценки размера записи `u32::MAX` резервирует
    // сотни гигабайт под `HashMap<Vec<u8>, Vec<u8>>` — процесс падает по OOM
    // РАНЬШЕ, чем цикл упрётся в усечение и вернёт честный `Err`.
    //
    // Тот же приём и тот же класс, что уже исправленный `d33085b`
    // (`ENTRY_MAP_REC_MIN_LEN` в `min-node/src/group_session.rs`): минимальная
    // запись — два `u32`-префикса нулевой длины, то есть 8 байт, и больше
    // `bytes.len() / 8` записей в буфере не помещается физически.
    let mut map = HashMap::with_capacity(map_count.min(bytes.len() / MAP_REC_MIN_LEN));
    for _ in 0..map_count {
        let k = read_len_prefixed(&mut cur)?;
        let v = read_len_prefixed(&mut cur)?;
        map.insert(k, v);
    }
    if !cur.is_eof() {
        return Err(codec_err("mls-snapshot: trailing bytes after map"));
    }
    Ok(Snapshot {
        label,
        pub_key,
        map,
    })
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], RatchetError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| codec_err("mls-snapshot: overflow"))?;
        if end > self.buf.len() {
            return Err(codec_err("mls-snapshot: unexpected EOF"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn read_u32(&mut self) -> Result<u32, RatchetError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    fn is_eof(&self) -> bool {
        self.pos == self.buf.len()
    }
}

fn read_len_prefixed(cur: &mut Cursor<'_>) -> Result<Vec<u8>, RatchetError> {
    let len = cur.read_u32()? as usize;
    Ok(cur.take(len)?.to_vec())
}

fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) -> Result<(), RatchetError> {
    push_u32(out, u32_from(data.len())?);
    out.extend_from_slice(data);
    Ok(())
}

fn push_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

fn u32_from(n: usize) -> Result<u32, RatchetError> {
    u32::try_from(n).map_err(|_| codec_err("mls-snapshot: длина > u32"))
}

#[cfg(test)]
mod tests {
    use super::{decode, encode, Snapshot, MAGIC};
    use std::collections::HashMap;

    /// `WITH-CAPACITY-UNTRUSTED-N`: `map_count` берётся из blob'а, а blob —
    /// это at-rest снимок, то есть та же граница доверия, что у уже
    /// исправленного `d33085b`.
    ///
    /// Без границы `HashMap::with_capacity(u32::MAX)` резервирует под
    /// `(Vec<u8>, Vec<u8>)` сотни гигабайт и роняет процесс по OOM РАНЬШЕ,
    /// чем цикл дойдёт до усечения и вернёт честный `Err`. Поэтому тест
    /// проверяет не «вернулся Err» саму по себе, а что до `Err` вообще
    /// удалось дожить.
    #[test]
    fn decode_rejects_inflated_map_count_without_reserving_for_it() {
        let mut forged = Vec::new();
        forged.extend_from_slice(MAGIC);
        forged.extend_from_slice(&0u32.to_be_bytes()); // label: пусто
        forged.extend_from_slice(&0u32.to_be_bytes()); // pub_key: пусто
        forged.extend_from_slice(&u32::MAX.to_be_bytes()); // map_count: ложь
                                                           // Ни одной настоящей записи следом.

        assert!(
            decode(&forged).is_err(),
            "усечённый snapshot обязан отвергаться, а не аллоцировать под \
             заявленное число записей"
        );
    }

    /// Контрольная рука. Без неё «граница» неотличима от «отвергаю всё
    /// большое»: честный снимок с сотнями записей обязан проходить.
    #[test]
    fn decode_accepts_an_honest_snapshot_with_many_records() {
        let mut map = HashMap::new();
        for i in 0..300u32 {
            map.insert(i.to_be_bytes().to_vec(), vec![0xAB; 24]);
        }
        let snap = Snapshot {
            label: b"label".to_vec(),
            pub_key: vec![0x11; 32],
            map: map.clone(),
        };
        let bytes = encode(&snap).unwrap();

        let back = decode(&bytes).expect("честный снимок обязан декодироваться");
        assert_eq!(back.map, map);
        assert_eq!(back.label, b"label");
        assert_eq!(back.pub_key, vec![0x11; 32]);
    }
}
