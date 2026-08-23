//! Запиненные якоря и state-machine-константы `Resource`.
//!
//! Все значения выведены из `python-rns/RNS/Resource.py` (1.2.5)
//! **константно, НЕ из runtime** — урок `MAX_DATA_LEN` (Buffer S4b):
//! нарезка part'ов и hashmap зависят от `sdu`; runtime-вывод дал бы
//! недетерминизм golden. Деривация записана здесь один раз и
//! ревьюится один раз (анти-дрейф).
//!
//! Wire-codec-константы (`MAPHASH_LEN`, `RANDOM_HASH_SIZE`,
//! `ADV_OVERHEAD`, `HASHMAP_MAX_LEN`, `COLLISION_GUARD_SIZE`,
//! flag-биты) живут слоем ниже — `min_packet::resource` (зеркало
//! `channel`↔`min-channel`); здесь — только state-machine.

// ───────────────────────── Деривация SDU ──────────────────────────
// python-rns константы (зафиксированы greps 2026-05-18):
//   Reticulum.MTU              = 500
//   Reticulum.TRUNCATED_HASHLENGTH = 128  → //8 = 16 байт
//   Reticulum.HEADER_MINSIZE   = 2+1+16*1 = 19
//   Reticulum.HEADER_MAXSIZE   = 2+1+16*2 = 35
//   Reticulum.IFAC_MIN_SIZE    = 1
//   Reticulum.MDU              = 500-35-1 = 464
//   Identity.HASHLENGTH        = 256      → //8 = 32 байта (SHA-256)
//   Identity.TOKEN_OVERHEAD    = 48  (iv16 + hmac32)
//   Identity.AES128_BLOCKSIZE  = 16
//   Packet.MDU                 = Reticulum.MDU = 464  (= Resource.SDU дефолт)
//   Link.MDU = floor((500-1-19-48)/16)*16 - 1
//            = floor(432/16)*16 - 1 = 27*16 - 1 = 431
//            (сверено с Buffer S4b: «Link.MDU 431»)
//
// `Resource.SDU = RNS.Packet.MDU = 464` — класс-дефолт.
// Инстанс: `self.sdu = link.mtu-HEADER_MAXSIZE-IFAC_MIN_SIZE` если
// `link.mtu`, иначе `link.mdu or Resource.SDU`. Для Min↔Min Link
// `link.mtu=None`, `link.mdu=431` ⇒ **sdu = 431**.

/// Класс-дефолт `Resource.SDU = RNS.Packet.MDU` (когда нет Link).
pub const SDU_DEFAULT: usize = 464;

/// Делитель, от которого считается [`MAX_PARTS`].
///
/// `RES-INCOMING-UNCAPPED`: раньше doc-комментарий здесь обещал «Enforced
/// before buffer allocation to bound `total_parts`» — и это было неправдой.
/// В `ResourceReceiver::accept` проверяется только `sdu == 0`; `SDU_MIN`
/// живёт исключительно как делитель в [`MAX_PARTS`], а enforcement'а нет
/// нигде.
///
/// Вводить его и не надо, и это не откладывание: `sdu` приходит от
/// вызывающего (Link MDU), а не из advertisement, то есть противником не
/// управляется, а sans-io API законно употребляется с маленьким `sdu`
/// (юнит на `sdu = 4`). Сторожить здесь нечего — сторожить надо `adv.t`,
/// см. [`MAX_TRANSFER_SIZE`].
pub const SDU_MIN: usize = 64;

/// Hard cap on `total_parts` derived from advertisement fields.
/// `MAX_TRANSFER_SIZE / SDU_MIN` = upper bound when both caps are applied.
/// Allocating beyond this before any byte arrives enables OOM on constrained
/// devices (Android); advertisements exceeding this cap are rejected.
///
/// `RES-INCOMING-UNCAPPED`: это **вторичный** страж, и он остался широким
/// намеренно. Первичный — [`MAX_TRANSFER_SIZE`] на `adv.t`, и он тугой:
/// при рабочем [`SDU`] = 414 честный максимум — 2533 части, а здесь их
/// 16 385. Разница в 6.5 раза не дефект, а разделение ролей: `sdu` приходит
/// НЕ из advertisement, а от вызывающего (Link MDU), то есть противником не
/// управляется. `MAX_PARTS` сторожит не противника, а неправильное
/// употребление sans-io API — вызов с крошечным `sdu`, при котором
/// ограниченный `t` всё равно даёт необъятную нарезку.
pub const MAX_PARTS: usize = MAX_TRANSFER_SIZE / SDU_MIN;

/// `RES-INCOMING-UNCAPPED`: потолок `adv.t` — объявленного размера ОДНОГО
/// входящего Resource'а.
///
/// Ставить его равным [`MAX_EFFICIENT_SIZE`] — ошибка, и дорогая: сегментация
/// у отправителя смотрит `original.len()` (`sender.rs`), а в advertisement
/// едет `t = stream.len()`, то есть УЖЕ зашифрованный поток. Величины разные,
/// и наш собственный честный максимум оказался бы отвергнут ровно на границе
/// — с симптомом «крупные вложения не доходят» и без единого повода
/// заподозрить кап.
///
/// Поэтому потолок = полезная нагрузка плюс всё, что поток набирает поверх
/// неё: [`STREAM_OVERHEAD_MAX`].
pub const MAX_TRANSFER_SIZE: usize = MAX_EFFICIENT_SIZE + STREAM_OVERHEAD_MAX;

/// Максимум, который поток Resource'а набирает поверх полезной нагрузки:
/// 4 Б `prefix_random` + шифрование Link-Token'ом (IV 16 + паддинг PKCS#7
/// ≤ 16 + HMAC 32).
///
/// Сложение здесь, а не в [`MAX_TRANSFER_SIZE`], чтобы слагаемые были видны
/// поимённо, — и оно НЕ доказательство: доказательство в
/// `the_largest_honest_transfer_is_still_accepted`, который строит отправителя
/// ровно на границе настоящим `Token`'ом и требует, чтобы приём его принял.
/// Сменится сюита — покраснеет юнит, а не проект.
pub const STREAM_OVERHEAD_MAX: usize = min_packet::resource::RANDOM_HASH_SIZE + 16 + 16 + 32;

/// Рабочий `sdu` для Min↔Min Link. Якорь нарезки part'ов:
/// `data[i*SDU..(i+1)*SDU]`, `total_parts = ceil(size/SDU)`.
///
/// `PKT-F12b`: **431 — это RNS-овское число, а не наше**, и держать его было
/// прямой ошибкой. Деривация выше исходит из 16-байтового адреса и
/// выравнивания под AES-CBC; у нас адрес 24 байта и XChaCha20-Poly1305 без
/// выравнивания, то есть наш собственный бюджет — `min_packet::mtu::LINK_MDU`
/// = 414. Своим (HEADER_1) part на 431 ещё влезал, с запасом 8 байт, а
/// **отрелеенный давал 516 > MTU 500**: транзитный узел дописывает
/// `transport_id`, и на первом же релее part выходил за кадр.
///
/// Что НЕ производно от этого числа, вопреки записи в бэклоге:
/// `min_packet::resource::HASHMAP_MAX_LEN` (74) и `min_channel` `MAX_DATA_LEN`
/// (423) — литералы, запиненные против python-rns. Расцеплять было нечего,
/// деривация от 431 жила только в их doc-комментариях; они поправлены, чтобы
/// следующий читатель не «починил» расхождение обратно.
pub const SDU: usize = min_packet::mtu::LINK_MDU;

// ───────────────────── Window (Resource.py:57-99) ─────────────────
/// `WINDOW` — стартовый размер окна.
pub const WINDOW: usize = 4;
/// `WINDOW_MIN` — абсолютный минимум окна.
pub const WINDOW_MIN: usize = 2;
/// `WINDOW_MAX_SLOW` — максимум для медленных линков.
pub const WINDOW_MAX_SLOW: usize = 10;
/// `WINDOW_MAX_VERY_SLOW` — максимум для очень медленных линков.
pub const WINDOW_MAX_VERY_SLOW: usize = 4;
/// `WINDOW_MAX_FAST` — максимум для быстрых линков.
pub const WINDOW_MAX_FAST: usize = 75;
/// `WINDOW_MAX = WINDOW_MAX_FAST` — глобальный максимум (для карт/guard).
pub const WINDOW_MAX: usize = WINDOW_MAX_FAST;
/// `FAST_RATE_THRESHOLD = WINDOW_MAX_SLOW - WINDOW - 2` = `10-4-2 = 4`.
pub const FAST_RATE_THRESHOLD: usize = WINDOW_MAX_SLOW - WINDOW - 2;
/// `VERY_SLOW_RATE_THRESHOLD`.
pub const VERY_SLOW_RATE_THRESHOLD: usize = 2;
/// `WINDOW_FLEXIBILITY` — минимальная гибкость окна.
pub const WINDOW_FLEXIBILITY: usize = 4;

/// `RATE_FAST = (50*1000)/8` байт/с (50 Kbps).
pub const RATE_FAST: f64 = (50.0 * 1000.0) / 8.0;
/// `RATE_VERY_SLOW = (2*1000)/8` байт/с (2 Kbps).
pub const RATE_VERY_SLOW: f64 = (2.0 * 1000.0) / 8.0;

// ──────────────── Размеры/таймауты (Resource.py:116-137) ──────────
/// `MAX_EFFICIENT_SIZE = 1*1024*1024 - 1` — порог сегментации
/// (cap 0xFFFFFF на сегмент в advertisement).
pub const MAX_EFFICIENT_SIZE: usize = 1024 * 1024 - 1;
/// `METADATA_MAX_SIZE = 16*1024*1024 - 1`.
pub const METADATA_MAX_SIZE: usize = 16 * 1024 * 1024 - 1;
/// `AUTO_COMPRESS_MAX_SIZE = 64*1024*1024`.
pub const AUTO_COMPRESS_MAX_SIZE: usize = 64 * 1024 * 1024;
/// `RESPONSE_MAX_GRACE_TIME`, с.
pub const RESPONSE_MAX_GRACE_TIME: f64 = 10.0;

/// `PART_TIMEOUT_FACTOR`.
pub const PART_TIMEOUT_FACTOR: f64 = 4.0;
/// `PART_TIMEOUT_FACTOR_AFTER_RTT`.
pub const PART_TIMEOUT_FACTOR_AFTER_RTT: f64 = 2.0;
/// `PROOF_TIMEOUT_FACTOR`.
pub const PROOF_TIMEOUT_FACTOR: f64 = 3.0;
/// `HMU_WAIT_FACTOR`.
pub const HMU_WAIT_FACTOR: f64 = 3.5;
/// `MAX_RETRIES`.
pub const MAX_RETRIES: u32 = 16;
/// `MAX_ADV_RETRIES`.
pub const MAX_ADV_RETRIES: u32 = 4;

/// `PKT-F1`: сколько раз отправитель в `AWAITING_PROOF` «стучит» повтором
/// последнего part'а, если proof не пришёл.
///
/// Столько же, сколько повторов объявления (`MAX_ADV_RETRIES`), и по той же
/// причине: это цена ОДНОГО потерянного контрольного пакета, а не ARQ данных.
/// Больше — это уже не починка одноразового proof'а, а платный шум в сцене,
/// ограниченной эфиром (урок `SIM-FIND-13-S3`).
pub const MAX_PROOF_KNOCKS: u32 = MAX_ADV_RETRIES;

/// `PKT-F1`: сколько приёмник живёт ПОСЛЕ сборки, чтобы ответить повторным
/// proof'ом на «стук» отправителя (TIME_WAIT), с.
///
/// Выведено из стука, а не выбрано: последний стук приходит на
/// `MAX_PROOF_KNOCKS`-м окне тишины, то есть не позже
/// `MAX_PROOF_KNOCKS * PART_RTX_TIMEOUT`; плюс одно окно запаса на грубость
/// драйверного тика (`PKT-F7`: период тика округляет дедлайн ВВЕРХ).
pub const PROOF_ECHO_TIME_WAIT: f64 = PART_RTX_TIMEOUT * (MAX_PROOF_KNOCKS as f64 + 1.0);
/// `SENDER_GRACE_TIME`, с.
pub const SENDER_GRACE_TIME: f64 = 10.0;
/// `PROCESSING_GRACE`, с.
pub const PROCESSING_GRACE: f64 = 1.0;
/// `RETRY_GRACE_TIME`, с.
pub const RETRY_GRACE_TIME: f64 = 0.25;
/// `PER_RETRY_DELAY`, с.
pub const PER_RETRY_DELAY: f64 = 0.5;
/// `WATCHDOG_MAX_SLEEP`, с.
pub const WATCHDOG_MAX_SLEEP: f64 = 1.0;

/// Замена RTT для sans-io `tick(now)` (bounded-port).
///
/// python-rns деривит таймауты part/proof из измеренного `link.rtt`
/// (`Resource.py:583`). RTT-адаптация = осознанный carry (R2/R3,
/// `receiver.rs`/`sender.rs` doc-header) — здесь RTT не трекается.
/// Берём консервативный фикс-RTT и применяем ИМЕННО те же python-факторы
/// (`PART_TIMEOUT_FACTOR`/`PROOF_TIMEOUT_FACTOR`), чтобы окна retry были
/// производными от референса, а не выдуманными. 1.5 с — выше типичного
/// mesh-RTT (LoRa/BLE), ниже Link STALE (720 с) ⇒ `MAX_RETRIES`-цикл
/// (≈`PART_TIMEOUT_FACTOR*ASSUMED_RTT*MAX_RETRIES` = 96 с) укладывается
/// до teardown.
pub const ASSUMED_RTT: f64 = 1.5;

/// Таймаут ожидания part'ов до re-request (receiver) и тишины peer'а
/// до fail (sender): `PART_TIMEOUT_FACTOR * ASSUMED_RTT` = 6.0 с.
pub const PART_RTX_TIMEOUT: f64 = PART_TIMEOUT_FACTOR * ASSUMED_RTT;

/// RNS-C2-S3b: нижний порог part-таймаута при известном RTT. На быстром
/// линке `PART_TIMEOUT_FACTOR_AFTER_RTT * rtt` может дать слишком агрессивный
/// re-request (флуд) — клампим снизу. 1 с >> typical mesh-RTT, << default 6 с.
pub const MIN_PART_RTX_TIMEOUT: f64 = 1.0;

/// RNS-C2-S3b: вывести part-rtx-таймаут из измеренного link-RTT (`Link.py`
/// `Resource.py:583` деривация). Известен RTT → `PART_TIMEOUT_FACTOR_AFTER_RTT
/// * rtt` (RNS снижает фактор 4→2 после измерения), клампнутый снизу
/// [`MIN_PART_RTX_TIMEOUT`]; неизвестен/невалиден → консервативный
/// [`PART_RTX_TIMEOUT`] (= prior поведение, нулевая регрессия).
pub fn part_rtx_timeout_for_rtt(rtt: Option<f64>) -> f64 {
    match rtt {
        Some(r) if r.is_finite() && r > 0.0 => {
            (PART_TIMEOUT_FACTOR_AFTER_RTT * r).max(MIN_PART_RTX_TIMEOUT)
        }
        _ => PART_RTX_TIMEOUT,
    }
}

// ─────────────── HMU-сентинел (Resource.py:139-140) ───────────────
// Канонически живут в `min_packet::resource` (wire-байт
// `request_data[0]` в RESOURCE_REQ) — слой-разделение; здесь
// re-export для SM-кода (единый источник, DRY).
pub use min_packet::{HASHMAP_IS_EXHAUSTED, HASHMAP_IS_NOT_EXHAUSTED};

// ─────────────── Статус-коды (Resource.py:142-152) ────────────────
// Транскрибированы как `u8` (НЕ enum): `REJECTED == NONE == 0x00`
// (псевдоним), а порядок важен для `status < ASSEMBLING` / `< COMPLETE`
// в watchdog/cancel — числовая монотонность сохранена дословно.
/// `NONE`.
pub const STATUS_NONE: u8 = 0x00;
/// `QUEUED`.
pub const STATUS_QUEUED: u8 = 0x01;
/// `ADVERTISED`.
pub const STATUS_ADVERTISED: u8 = 0x02;
/// `TRANSFERRING`.
pub const STATUS_TRANSFERRING: u8 = 0x03;
/// `AWAITING_PROOF`.
pub const STATUS_AWAITING_PROOF: u8 = 0x04;
/// `ASSEMBLING`.
pub const STATUS_ASSEMBLING: u8 = 0x05;
/// `COMPLETE`.
pub const STATUS_COMPLETE: u8 = 0x06;
/// `FAILED`.
pub const STATUS_FAILED: u8 = 0x07;
/// `CORRUPT`.
pub const STATUS_CORRUPT: u8 = 0x08;
/// `REJECTED` — псевдоним `NONE` (`Resource.py:152`).
pub const STATUS_REJECTED: u8 = STATUS_NONE;

#[cfg(test)]
mod tests {
    use min_packet::mtu;

    /// `PKT-F12b` — **ЗАКРЫТ**. Деривация [`super::SDU`] выше RNS-овская:
    /// 16-байтовый адрес (`HEADER_MINSIZE = 19`), `TOKEN_OVERHEAD = 48`
    /// (AES-CBC iv+hmac) и выравнивание по блоку AES-128. Ни одно из трёх у нас
    /// не действует: адрес 24 байта, XChaCha20-Poly1305 без выравнивания.
    ///
    /// Тест сторожит не значение, а **свойство**: part обязан пережить релей.
    /// Пинить `SDU == 414` значило бы пинить сегодняшнюю арифметику; пинится
    /// то, ради чего число выбрано.
    #[test]
    fn a_part_survives_being_relayed() {
        // Якорь нарезки = НАШ бюджет Link'а, а не RNS-овский.
        assert_eq!(super::SDU, mtu::LINK_MDU);

        // Свой (HEADER_1) part влезает.
        let own = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + super::SDU;
        assert!(own <= mtu::MTU - mtu::IFAC_MIN_SIZE);

        // И — вот ради чего правка — переживает транзитный узел, который
        // дописывает `transport_id`. На `SDU = 431` здесь было 516 > 500,
        // то есть part выходил за кадр на ПЕРВОМ ЖЕ релее.
        let relayed = own + mtu::RELAY_GROWTH;
        assert!(
            relayed <= mtu::MTU,
            "отрелеенный part {relayed} Б не влезает в MTU {}",
            mtu::MTU
        );

        // Контрольная рука: RNS-овские 431 на этой же сцене НЕ проходят —
        // иначе «влезает» было бы верно при любом значении и ничего не значило.
        let rns_relayed =
            mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + 431 + mtu::RELAY_GROWTH;
        assert!(
            rns_relayed > mtu::MTU,
            "сцена обязана различать 431 и {}: иначе тест не сторожит ничего",
            super::SDU
        );

        // Бюджет выбран впритык, без непотраченного запаса.
        assert_eq!(
            mtu::LINK_MDU + mtu::HEADER_MAXSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD,
            mtu::MTU - mtu::IFAC_MIN_SIZE
        );
    }
}
