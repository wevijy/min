//! LXMF propagation-stamp PoW-валидатор (SEC-2 анти-спам).
//!
//! Чистый byte-exact порт reference python-LXMF 0.9.8:
//! - `stamp_workblock`   — `LXMF/LXStamper.py:49-60`.
//! - `stamp_valid`       — `LXMF/LXStamper.py:73-77`.
//! - `validate_pn_stamp` — `LXMF/LXStamper.py:84-96`.
//! - enforcement-стоимость — `LXMF/LXMRouter.py:2121` (propagation-ingest):
//!   `min_accepted_cost = max(0, propagation_stamp_cost(16) - flex(3)) = 13`
//!   (резолвит вызывающий из конфига; модуль чистый, берёт `target_cost`).
//!
//! Cross-тестируется byte-exact против `tests/interop/lxmf_stamp_vectors.json`
//! (golden из РЕАЛЬНОГО python-LXMF; проектный wire red-line — урок SEC-2:
//! self-consistent Rust-тесты недостаточны, нужен ground-truth-авторитет).
//!
//! **Порт односторонний: валидатор есть, генератора нет** (подтверждено
//! grep'ом по workspace, 2026-07-31 — ноль реализаций `generate_stamp` /
//! `get_propagation_stamp`). Следствие, которое надо знать перед планами на
//! interop: заливка на ЛЮБУЮ стандартную propagation-ноду с ненулевым
//! `propagation_stamp_cost` получит `ERROR_INVALID_STAMP` + teardown +
//! троттлинг (`LXMF/LXMRouter.py`), потому что штампа в пачке не будет.
//! Генератор — это PoW ценой десятков секунд на слабом Android на КАЖДУЮ
//! заливку, поэтому он не «недоделка», а wire-решение: `PKT-F10b`.

use min_crypto::hkdf_kdf;
use sha2::{Digest, Sha256};

/// `LXMF/LXMessage.py:62` — `LXMF_OVERHEAD`.
pub const LXMF_OVERHEAD: usize = 112;
/// `LXMF/LXStamper.py:15` — `STAMP_SIZE = HASHLENGTH//8` (256/8).
pub const STAMP_SIZE: usize = 32;
/// `LXMF/LXStamper.py:13` — `WORKBLOCK_EXPAND_ROUNDS_PN` (propagation-node).
pub const PN_ROUNDS: u32 = 1000;
/// HKDF-чанк на раунд (`LXStamper.stamp_workblock` `length=256`).
const WB_CHUNK: usize = 256;

/// Минимально принимаемая propagation-нодой стоимость stamp'а.
/// `LXMF/LXMRouter.py:2121` (PN-ingest): `max(0, propagation_stamp_cost
/// minus flexibility)`; reference-дефолты `PROPAGATION_COST=16` (:54),
/// `PROPAGATION_COST_FLEX=3` (:53) ⇒ `13` (= `PROPAGATION_COST_MIN` :52).
/// Кастомный cost/flex из конфига = carry (MVP: reference-дефолт).
pub const MIN_ACCEPTED_COST: u32 = 13;

fn full_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `RNS.vendor.umsgpack.packb(n)` для неотрицательных int — байт-в-байт.
///
/// fixint `0..=127` → 1 байт; uint8 `128..=255` → `cc XX`; uint16
/// `256..=65535` → `cd XX XX` (BE); uint32 → `ce XXXXXXXX` (BE,
/// defensive — для раундов `0..1000` не достигается). Сверено с golden
/// (`0→00 127→7f 128→cc80 255→ccff 256→cd0100 999→cd03e7`).
pub fn umsgpack_packb_uint(n: u32) -> Vec<u8> {
    if n <= 0x7f {
        vec![n as u8]
    } else if n <= 0xff {
        vec![0xcc, n as u8]
    } else if n <= 0xffff {
        vec![0xcd, (n >> 8) as u8, n as u8]
    } else {
        let mut v = vec![0xce];
        v.extend_from_slice(&n.to_be_bytes());
        v
    }
}

/// `LXStamper.stamp_workblock(material, expand_rounds=PN_ROUNDS)`.
///
/// `workblock = ‖_{n=0}^{999} HKDF-SHA256(len=256, ikm=material,
/// salt=SHA256(material‖umsgpack(n)), info=∅)` ⇒ 256000 байт.
pub fn stamp_workblock(material: &[u8]) -> Vec<u8> {
    let mut wb = Vec::with_capacity(PN_ROUNDS as usize * WB_CHUNK);
    for n in 0..PN_ROUNDS {
        let mut salt_in = Vec::with_capacity(material.len() + 4);
        salt_in.extend_from_slice(material);
        salt_in.extend_from_slice(&umsgpack_packb_uint(n));
        let salt = full_hash(&salt_in);
        // RNS hkdf(context=None) ≡ пустой info (verified в IFAC).
        wb.extend_from_slice(&hkdf_kdf::derive(material, Some(&salt), &[], WB_CHUNK));
    }
    wb
}

/// `LXStamper.stamp_valid` — `int(SHA256(wb‖stamp), big) <= 1<<(256-cost)`.
///
/// `target_cost==0` ⇒ всегда valid (`1<<256` ≥ любой 256-битный результат).
pub fn stamp_valid(stamp: &[u8], target_cost: u32, workblock: &[u8]) -> bool {
    if target_cost == 0 {
        return true;
    }
    if target_cost > 256 {
        return false;
    }
    let mut h = Sha256::new();
    h.update(workblock);
    h.update(stamp);
    let result: [u8; 32] = h.finalize().into();

    // target = 2^(256-cost): единственный set-бит. Позиция от MSB = cost-1.
    let mut target = [0u8; 32];
    let msb_pos = (target_cost - 1) as usize; // 0..=255
    target[msb_pos / 8] = 1 << (7 - (msb_pos % 8));

    // valid ⇔ result <= target (big-endian лексикографически).
    result <= target
}

/// `LXStamper.validate_pn_stamp` — guard + split + workblock + valid.
///
/// `transient_data = lxm_data ‖ stamp(32)`. `len <= LXMF_OVERHEAD+STAMP_SIZE`
/// ⇒ невалиден до PoW (как reference `return None,…`).
pub fn validate_pn_stamp(transient_data: &[u8], target_cost: u32) -> bool {
    if transient_data.len() <= LXMF_OVERHEAD + STAMP_SIZE {
        return false;
    }
    let split = transient_data.len() - STAMP_SIZE;
    let lxm_data = &transient_data[..split];
    let stamp = &transient_data[split..];
    let transient_id = full_hash(lxm_data);
    let workblock = stamp_workblock(&transient_id);
    stamp_valid(stamp, target_cost, &workblock)
}
