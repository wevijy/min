// SPDX-License-Identifier: Apache-2.0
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
//! **Два штампа, не один.** Здесь их обоих:
//! - **message-штамп LXMF** ([`validate_pn_stamp`]) — работа над plaintext'ом
//!   LXMF. Нам его проверять негде: propagation-нода plaintext'а не видит
//!   (SEC-3), а `ingest_propagation_batch` production-вызовов не имеет.
//!   Оставлен как byte-exact порт для interop-сверки.
//! - **envelope-штамп Min** ([`generate_envelope_stamp`],
//!   [`validate_envelope_stamp`]) — работа над байтами КОНВЕРТА (`ver=4`,
//!   `PKT-F10b`). Считает отправитель, проверяет нода, ничего не расшифровывая.
//!   Формула работы та же (`stamp_workblock` + [`stamp_valid`]), отличается
//!   только материал: `SHA-256(конверт без хвостовых 32 байт)` вместо
//!   `SHA-256(lxm_data)`.
//!
//! Interop-граница записана честно: заливка на СТАНДАРТНУЮ propagation-ноду
//! LXMF по-прежнему не пройдёт — ей нужен message-штамп в пачке, а мы шлём
//! конверт. Закрыто это не штампами, а 24-байтными адресами (`ANNOUNCE-A1`).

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

/// Минимально принимаемая стоимость **message-штампа LXMF** — величина
/// референса, а не наша политика.
/// `LXMF/LXMRouter.py:2121` (PN-ingest): `max(0, propagation_stamp_cost
/// minus flexibility)`; reference-дефолты `PROPAGATION_COST=16` (:54),
/// `PROPAGATION_COST_FLEX=3` (:53) ⇒ `13` (= `PROPAGATION_COST_MIN` :52).
/// Кастомный cost/flex из конфига = carry (MVP: reference-дефолт).
///
/// **Не путать с `propagation.stamp_cost`** (`PKT-F10b`, дефолт **10**): это
/// стоимость НАШЕГО envelope-штампа, и она сознательно ниже референсной —
/// у LXMF её платит десктопный демон, у нас телефон.
pub const MIN_ACCEPTED_COST: u32 = 13;

use min_identity::full_hash;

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

/// `PKT-F10b`: материал работы для envelope-штампа — `SHA-256` тела конверта
/// (всё, кроме хвостовых 32 байт). Границу режет
/// `min_crypto::propagation::parse_envelope_outer`, здесь только хеш: так
/// отправитель и нода считают материал ОДНОЙ функцией, а не двумя похожими.
pub fn envelope_stamp_material(stamp_material_bytes: &[u8]) -> [u8; 32] {
    full_hash(stamp_material_bytes)
}

/// Найти штамп для `material` стоимостью `target_cost`.
///
/// Порт `LXStamper.generate_stamp` (`LXMF/LXStamper.py:123-144`, ветка
/// `job_simple`): workblock считается ОДИН раз, дальше перебираются кандидаты,
/// пока не сойдётся [`stamp_valid`]. Ожидаемое число попыток — `2^cost`.
///
/// **Отличие от референса, намеренное:** кандидаты берутся счётчиком, а не
/// `os.urandom`. Материал уникален для каждого конверта (в нём эфемерный
/// X25519-ключ), поэтому предвычислить перебор нельзя и без случайности, а
/// детерминизм нужен симулятору (OsRng — его red-line) и golden-векторам.
///
/// `target_cost == 0` ⇒ первый же кандидат валиден (порт `stamp_valid`).
/// Работа синхронная и считается секундами — вызывать только из
/// `spawn_blocking`, никогда из async-контекста.
pub fn generate_envelope_stamp(material: &[u8; 32], target_cost: u32) -> [u8; STAMP_SIZE] {
    let workblock = stamp_workblock(material);
    let mut candidate = [0u8; STAMP_SIZE];
    let mut counter: u64 = 0;
    loop {
        candidate[..8].copy_from_slice(&counter.to_be_bytes());
        if stamp_valid(&candidate, target_cost, &workblock) {
            return candidate;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Node-side: проверить envelope-штамп на байтах конверта как они пришли.
///
/// `false` — конверт не разобрался, штампа нет (`ver=3`) либо работа не сошлась.
/// Стоимость проверки — один workblock + один хеш (единицы мс) против `2^cost`
/// попыток у отправителя; в этой асимметрии весь смысл.
pub fn validate_envelope_stamp(envelope_bytes: &[u8], target_cost: u32) -> bool {
    let Ok(outer) = min_crypto::propagation::parse_envelope_outer(envelope_bytes) else {
        return false;
    };
    let Some(stamp) = outer.stamp else {
        return false;
    };
    let material = envelope_stamp_material(outer.stamp_material);
    let workblock = stamp_workblock(&material);
    stamp_valid(stamp, target_cost, &workblock)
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

#[cfg(test)]
// Печать в тесте — диагностика прогона, а не отладочный след в библиотеке;
// workspace-линт print_stdout снят адресно на этот модуль.
#[allow(clippy::print_stdout)]
mod envelope_stamp_tests {
    use super::*;
    use min_crypto::propagation::{
        ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
        PROPAGATION_ENVELOPE_VER_PQ, PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
    };

    /// Конверт-заготовка: настоящий `ver=4` строит
    /// `min_ratchet::offline_envelope`, но штампу безразлично содержимое —
    /// он считается по байтам.
    fn body(ver: u8, fill: u8) -> Vec<u8> {
        let mut v = vec![fill; PROPAGATION_ENVELOPE_HEADER_LEN + 64];
        v[0] = PROPAGATION_ENVELOPE_PREFIX;
        v[1] = ver;
        v
    }

    fn stamped(mut body: Vec<u8>, cost: u32) -> Vec<u8> {
        let material = envelope_stamp_material(&body);
        let stamp = generate_envelope_stamp(&material, cost);
        body.extend_from_slice(&stamp);
        body
    }

    /// Дешёвая стоимость: тест обязан считаться за миллисекунды. Цена
    /// продуктового `13` мерится отдельно (`docs/rns-diff/`), не в юнитах.
    const TEST_COST: u32 = 4;

    #[test]
    fn generated_stamp_validates_at_its_cost() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x11), TEST_COST);
        assert_eq!(
            envelope.len(),
            PROPAGATION_ENVELOPE_HEADER_LEN + 64 + ENVELOPE_STAMP_LEN
        );
        assert!(validate_envelope_stamp(&envelope, TEST_COST));
    }

    /// Штамп коммитит ко ВСЕМ байтам конверта: правка любого — от версии до
    /// последнего байта шифротекста — меняет материал, а значит и workblock,
    /// по которому проверяется работа.
    ///
    /// Проверяется именно материал, а не вердикт: **отвергнуть подделку
    /// наверняка PoW и не может** — испорченный конверт сходится случайно с
    /// вероятностью `2^-cost`. При тестовой стоимости 4 это 1/16, и один из
    /// проверявшихся байтов в неё попал (найдено этим же тестом). Гарантию
    /// даёт продуктовая стоимость: подделать = заплатить столько же, сколько
    /// честный отправитель (`2^13` попыток), а не «сломать хеш».
    #[test]
    fn any_flipped_byte_changes_the_stamp_material() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x22), TEST_COST);
        let split = envelope.len() - ENVELOPE_STAMP_LEN;
        let material = envelope_stamp_material(&envelope[..split]);

        for pos in 0..split {
            let mut tampered = envelope.clone();
            tampered[pos] ^= 0x01;
            assert_ne!(
                envelope_stamp_material(&tampered[..split]),
                material,
                "правка байта {pos} обязана менять материал работы"
            );
        }
    }

    /// Перенести оплаченный штамп на другой конверт нельзя — материал разный.
    /// Вердикт здесь детерминирован (байты фиксированы), но общая гарантия —
    /// та же `2^-cost`, что и у подделки: см. тест материала выше.
    #[test]
    fn stamp_is_not_transferable_between_envelopes() {
        let paid = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x33), TEST_COST);
        let stolen = &paid[paid.len() - ENVELOPE_STAMP_LEN..];

        let mut other = body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x44);
        other.extend_from_slice(stolen);
        assert!(!validate_envelope_stamp(&other, TEST_COST));
    }

    /// `ver=3` — конверт без штампа: проверка не «проходит по умолчанию»,
    /// а честно возвращает `false`. Решение «а можно ли ему без штампа»
    /// принимает политика ноды, не эта функция.
    #[test]
    fn unstamped_version_is_not_valid_by_default() {
        let envelope = body(PROPAGATION_ENVELOPE_VER_PQ, 0x55);
        assert!(!validate_envelope_stamp(&envelope, TEST_COST));
        assert!(
            !validate_envelope_stamp(&envelope, 0),
            "даже при cost=0 отсутствующий штамп не считается валидным"
        );
    }

    /// Мусор и обрезки не должны паниковать парсер.
    #[test]
    fn garbage_is_rejected_not_panicked() {
        assert!(!validate_envelope_stamp(&[], TEST_COST));
        assert!(!validate_envelope_stamp(&[0xC0, 4], TEST_COST));
        assert!(!validate_envelope_stamp(&[0xFF; 200], TEST_COST));
    }

    /// `cost = 0` — механизм выключен: первый же кандидат валиден (порт
    /// `stamp_valid`, `1<<256` ≥ любого результата). Нужно симулятору.
    #[test]
    fn zero_cost_accepts_first_candidate() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x66), 0);
        assert!(validate_envelope_stamp(&envelope, 0));
        assert_eq!(
            &envelope[envelope.len() - ENVELOPE_STAMP_LEN..],
            &[0u8; ENVELOPE_STAMP_LEN],
            "счётчик стартует с нуля ⇒ первый кандидат нулевой"
        );
    }

    /// Цена перебора на ЭТОЙ машине — замер, а не оценка в доке.
    /// Запуск: `cargo test -p min-node --release --lib -- --ignored --nocapture
    /// stamp_cost_price`. `#[ignore]`, потому что секунды в обычном прогоне
    /// тестов — это не проверка, а налог.
    #[test]
    #[ignore = "замер цены PoW, не проверка поведения"]
    fn stamp_cost_price_measured() {
        for cost in [10u32, 13, 16] {
            let material = [0x5Au8; 32];
            let t = std::time::Instant::now();
            let _ = generate_envelope_stamp(&material, cost);
            println!("cost={cost}: {:?}", t.elapsed());
        }
    }

    /// Штамп, оплаченный дешевле требуемого, отвергается.
    #[test]
    fn cheaper_stamp_is_rejected_at_higher_cost() {
        let envelope = stamped(body(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, 0x77), 1);
        // cost=1 сходится с вероятностью 1/2 на кандидата, cost=20 — 1/2^20.
        assert!(!validate_envelope_stamp(&envelope, 20));
    }
}
