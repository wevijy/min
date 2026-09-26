// SPDX-License-Identifier: Apache-2.0
//! Именованные пресеты каналов. Числа — **модельные, не измеренные**:
//! порядок величин типичных технологий, отправная точка для сценариев
//! (override любых полей — через TOML `[link]` или структурный literal).

use crate::link::{LinkModel, LossModel, MtuPolicy};

/// BLE MTU по умолчанию — синхронизирован с
/// `min_transport::DEFAULT_BLE_MTU` (ble-reticulum), проверяется тестом.
pub const BLE_MTU: usize = 185;
/// Заголовок BLE-фрагмента (`BleFragmenter::HEADER_SIZE`): payload
/// фрагмента = MTU − header.
pub const BLE_FRAG_HEADER: usize = 5;
/// Типичный LoRa-фрейм (SX127x FIFO).
pub const LORA_MTU: usize = 255;
/// Wi-Fi adhoc / AutoInterface UDP-датаграмма: MTU канального слоя. Пакеты
/// крупнее IP-фрагментируются (`MtuPolicy::Fragment`), фрагмент = MTU.
pub const WIFI_ADHOC_MTU: usize = 1_400;
/// **Замеренный** (не выведенный) размер production-announce на проводе:
/// `--trace packets` на `line_convergence`, 2026-07-29 — **187 Б** своего и
/// **211 Б** отрелеенного (+24 = `transport_id` HEADER_2).
///
/// Раскладка: `min_packet::MIN_ANNOUNCE_LEN` = 175 + 12 Б профиля v2
/// (`[тег][len name][name][len status][len prekey]` при имени `node1` и пустых
/// статусе/пре-ключе). PQ-материала на проводе нет вовсе — ANNOUNCE-A5 увёл
/// ML-DSA-ключ, ML-DSA-подпись и ML-KEM пре-ключ в адресный PQ-бандл
/// (`min_ratchet::pq_bundle`, тянется один раз за жизнь контакта).
///
/// Прежнее имя константы — `PQ_ANNOUNCE_WIRE_BYTES` = 7008 (замер 2026-07-27).
/// Переименована намеренно, а не «обновлено число»: у неё изменился СМЫСЛ, и
/// компилятор обязан привести к обоим call-сайтам, где считалась вероятность
/// потери — иначе тесты продолжили бы утверждать про 39 фрагментов под новым
/// значением. Разница — **37.5×**.
pub const SLIM_ANNOUNCE_WIRE_BYTES: usize = 187;

impl LinkModel {
    /// Проводной/локальный TCP: ~1ms, 100 Mбит/с, без потерь.
    pub fn preset_tcp_lan() -> Self {
        Self {
            latency_ms: 1,
            bandwidth_bps: 100_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        }
    }

    /// Интернет-WAN: ~40ms, 10 Mбит/с, редкие потери.
    pub fn preset_tcp_wan() -> Self {
        Self {
            latency_ms: 40,
            bandwidth_bps: 10_000_000,
            loss: LossModel::Uniform { p: 0.001 },
            dup_p: 0.0,
            reorder_p: 0.01,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        }
    }

    /// Wi-Fi adhoc/multicast (AutoInterface): ~3ms, 20 Mбит/с, ~1% потерь.
    /// UDP-датаграмма: пакеты крупнее MTU IP-фрагментируются
    /// (`MtuPolicy::Fragment`) — потеря любого IP-фрагмента = потеря пакета
    /// (`LossModel::PerFragment`). Мелкий пакет (< MTU) = 1 фрагмент = плоские
    /// ~1%. (Прежний пример «PQ-announce ~5.4KB = 4 фрагмента» снят: после
    /// `ANNOUNCE-A5` визитка 187 Б = один фрагмент. Механизм цел — раздув
    /// пакета дорожает предсказуемо, — но иллюстрация была на числе,
    /// которого больше нет.)
    pub fn preset_wifi_adhoc() -> Self {
        Self {
            latency_ms: 3,
            bandwidth_bps: 20_000_000,
            loss: LossModel::PerFragment {
                frag_payload: WIFI_ADHOC_MTU,
                p_frag: 0.01,
            },
            dup_p: 0.001,
            reorder_p: 0.01,
            mtu: WIFI_ADHOC_MTU,
            mtu_policy: MtuPolicy::Fragment,
        }
    }

    /// BLE: ~30ms, ~700 кбит/с, потери на фрагмент 2% (потеря фрагмента =
    /// потеря пакета). A5: слим-announce 187 Б = 2 фрагмента ⇒ p_pkt ≈ 0.04
    /// (было 7008 Б = 39 фрагментов и 0.55).
    /// `MtuPolicy::Fragment`: пакеты крупнее MTU проходят через
    /// BLE-фрагментацию нижнего слоя.
    pub fn preset_ble() -> Self {
        Self {
            latency_ms: 30,
            bandwidth_bps: 700_000,
            loss: LossModel::PerFragment {
                frag_payload: BLE_MTU - BLE_FRAG_HEADER,
                p_frag: 0.02,
            },
            dup_p: 0.0,
            reorder_p: 0.02,
            mtu: BLE_MTU,
            mtu_policy: MtuPolicy::Fragment,
        }
    }

    /// LoRa: ~500ms, ~5 кбит/с, 5% потерь, жёсткий MTU 255 без фрагментации.
    ///
    /// ⚠️ Прежняя редакция этого докблока оправдывала `Drop` тем, что «RNS сам
    /// держит пакеты < MTU». Для НАШЕГО Resource-слоя это неверно, и на нём
    /// стояло целое чтение сцены — см.
    /// [`lora_preset_drops_every_resource_part`](tests::lora_preset_drops_every_resource_part).
    ///
    /// # Первый контакт по LoRa падает в ноль, и стен на пути ДВЕ, по порядку
    ///
    /// Порядок важен: читатель, знающий только про вторую, пойдёт крутить
    /// `latency_ms` и `bandwidth_bps` и не сдвинет ноль ни на йоту.
    ///
    /// 1. **MTU, и она первая.** `SDU == LINK_MDU`, поэтому `resource_part` на
    ///    проводе весит 475 Б (`HEADER_MINSIZE_LINK` 19 + `LINK_ENVELOPE_OVERHEAD`
    ///    42 + `LINK_MDU` 414) против кадра 255 Б, и при `MtuPolicy::Drop`
    ///    гибнет в `net.rs` на сравнении `len > link.mtu` — ДО задержки, полосы
    ///    и потерь. Детерминированно, без seed'а и без времени. Замер:
    ///    `mtu_drop` у part'ов **101 из 101**, `ok` у part'ов ноль, при том что
    ///    визитка 187 Б проходит 30 раз. PQ-бандл собран из part'ов ⇒ не
    ///    переезжает ⇒ `ctx.ratchet = 0`.
    /// 2. **Ёмкость, и она НЕ ИЗМЕРЕНА этим замером.** `mtu_drop 101/101`
    ///    доказывает первую стену и не говорит ничего о том, что за ней.
    ///    Контрфакт с ровно одним подменённым рычагом (`--set link.mtu=65536`,
    ///    те же 500 мс / 5 кбит/с / 5%) вскрывает её существование: `Ratchet`
    ///    появляется и берёт 55.9% эфира, доставка всё равно 0.000, но уже с
    ///    занятостью 59.5%, коллизиями 4.4% и 131 отброшенным кадром из 371.
    ///    Это показание контрфактной сцены, а не боевого пресета.
    pub fn preset_lora() -> Self {
        Self {
            latency_ms: 500,
            bandwidth_bps: 5_000,
            loss: LossModel::Uniform { p: 0.05 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: LORA_MTU,
            mtu_policy: MtuPolicy::Drop,
        }
    }

    /// Пресет по имени (TOML `preset = "..."`).
    pub fn preset_by_name(name: &str) -> Option<Self> {
        match name {
            "tcp_lan" => Some(Self::preset_tcp_lan()),
            "tcp_wan" => Some(Self::preset_tcp_wan()),
            "wifi_adhoc" => Some(Self::preset_wifi_adhoc()),
            "ble" => Some(Self::preset_ble()),
            "lora" => Some(Self::preset_lora()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ble_mtu_matches_min_transport_default() {
        assert_eq!(BLE_MTU, min_transport::DEFAULT_BLE_MTU as usize);
    }

    #[test]
    fn preset_by_name_roundtrip() {
        for name in ["tcp_lan", "tcp_wan", "wifi_adhoc", "ble", "lora"] {
            assert!(LinkModel::preset_by_name(name).is_some(), "{name}");
        }
        assert!(LinkModel::preset_by_name("adsl").is_none());
    }

    /// ANNOUNCE-A5: цена визитки на BLE. Тест перевёрнут вместе со слайсом —
    /// раньше он фиксировал, что announce **не долетает** (39 фрагментов,
    /// p ≈ 0.55), теперь фиксирует, что долетает (2 фрагмента, p ≈ 0.04).
    /// Если он снова начнёт видеть severe-потерю, значит на broadcast-путь
    /// вернулся PQ-материал.
    #[test]
    fn ble_slim_announce_loss_is_low() {
        let ble = LinkModel::preset_ble();
        let p = ble.loss.packet_loss_p(SLIM_ANNOUNCE_WIRE_BYTES);
        let frag_payload = BLE_MTU - BLE_FRAG_HEADER;
        let frags = SLIM_ANNOUNCE_WIRE_BYTES.div_ceil(frag_payload);
        assert_eq!(frags, 2, "слим-визитка обязана укладываться в 2 фрагмента");
        assert!(p < 0.05, "2 фрагмента × 2% ⇒ p_pkt ≈ 0.04, got {p}");
    }

    /// `SIM-LORA-FIRST-CONTACT-INFEASIBLE`: почему на `lora` в ноль — и что
    /// именно этот ноль означает.
    ///
    /// **Что записано в бэклоге.** «На `link.preset=lora` (500 мс, 5 кбит/с)
    /// обе руки дают 120 из 120 прогонов в ноль при `ctx.ratchet = 0`». Исход
    /// верен, а причина в записи названа неверно: к 500 мс и 5 кбит/с нуль
    /// `ctx.ratchet` отношения не имеет.
    ///
    /// **Замер 2026-09-01, `ble_secure_1_1` + `--set link.preset=lora
    /// --set medium.preset=lora`, `--trace packets`, seed сцены.** Разбор 219
    /// пакетных записей трейса по исходам:
    ///
    /// | исход | механизм | n | байт |
    /// |---|---|---|---|
    /// | `mtu_drop` | `resource_part` | **101** | 475 |
    /// | `ok` | `announce` | 30 | 187 |
    /// | `ok` | `link_request` / `link_proof` | 6 / 6 | 94 / 118 |
    /// | `ok` | `resource_req` / `resource_adv` | 46 / 6 | 102-110 / 191 |
    /// | `loss` | (все классы) | 6 | 88-187 |
    ///
    /// `ok`-записей у `resource_part` — **ноль из 101**. Ни один part не
    /// доехал до эфира вообще: он гибнет на `net.rs:729` (`len > link.mtu`
    /// при [`MtuPolicy::Drop`]), то есть ДО задержки, ДО полосы и ДО потерь.
    /// PQ-бандл собран из part'ов ⇒ не переезжает ⇒ рэтчет не с чего начать,
    /// отсюда `ctx.ratchet = 0`. Занятость среды на той руке 41.4%, очередь
    /// отбросила 0 кадров — то есть канал даже не был узким местом.
    ///
    /// **Контрфакт (подменён РОВНО один рычаг — `--set link.mtu=65536`;
    /// 500 мс, 5 кбит/с и 5% потерь те же).** `Ratchet` появляется и берёт
    /// **55.9%** эфира, `ResourcePart` — 26.2%: механизм, «которого не было»,
    /// исполняется. Доставка при этом всё равно 0.000, но уже по другой
    /// причине и с другими приборами: занятость 59.5%, коллизии 4.4%,
    /// очередь **отбросила 131 кадр из 371**, ожидание 110 с при эфире 151 с.
    /// То есть стен две, последовательно: MTU и лишь за ней — ёмкость.
    ///
    /// **Что сторожит этот тест.** Первую стену, арифметикой, без сцены: part
    /// нарезан под НАШ Link-бюджет (`min-resource`: `SDU == LINK_MDU`), и на
    /// проводе он шире LoRa-кадра. Контрольная половина (визитка проходит)
    /// обязательна: без неё «всё дропается» было бы верно при любом MTU и не
    /// различало бы руки.
    #[test]
    fn lora_preset_drops_every_resource_part() {
        use min_packet::mtu;

        // Ровно та же сумма, которой `min-resource` проверяет, что part
        // переживает релей (`min-resource/src/consts.rs`, `SDU == LINK_MDU`).
        let part_wire = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + mtu::LINK_MDU;
        // Литерал, а не имя: тест обязан покраснеть от СМЕНЫ ЗНАЧЕНИЯ, а не
        // следовать за ним. 475 — замеренная ширина part'а в трейсе выше.
        assert_eq!(
            part_wire, 475,
            "ширина Resource-part'а на проводе изменилась; замер в шапке              (475 Б, 101 запись) больше не описывает этот код"
        );

        let lora = LinkModel::preset_lora();
        assert_eq!(
            lora.mtu_policy,
            MtuPolicy::Drop,
            "пресет перестал ронять крупные кадры — стена, описанная выше,              исчезла, и вместе с ней смысл этого теста"
        );
        assert!(
            part_wire > lora.mtu,
            "part {part_wire} Б перестал превышать LoRa-кадр {} Б: если это              намеренная правка, вместе с ней перепишите шапку — нуль              `ctx.ratchet` на lora объяснялся именно этим",
            lora.mtu
        );

        // Контрольная половина: визитка в кадр влезает, значит «дропается всё»
        // ложно, и различитель у утверждения выше есть. В трейсе — 30 `ok`.
        assert!(
            SLIM_ANNOUNCE_WIRE_BYTES <= lora.mtu,
            "визитка {SLIM_ANNOUNCE_WIRE_BYTES} Б не влезает в LoRa-кадр {} Б:              тогда на lora не проходит ВООБЩЕ ничего, и запись бэклога              («первый контакт не складывается») означала бы другое",
            lora.mtu
        );
    }

    #[test]
    fn wifi_adhoc_fragments_not_drops_oversized() {
        // SIM-FIND-3: реальный Wi-Fi/AutoInterface IP-фрагментирует, а не
        // роняет пакеты > MTU. Пресет должен фрагментировать, иначе
        // PQ-announce (7 КБ) = 100% mtu_drop = нереалистичный blackout.
        let wifi = LinkModel::preset_wifi_adhoc();
        assert_eq!(wifi.mtu_policy, MtuPolicy::Fragment);
        // Мелкий пакет = 1 фрагмент = плоские ~1% (паритет со старой Uniform).
        assert!((wifi.loss.packet_loss_p(200) - 0.01).abs() < 1e-9);
        // A5: слим-визитка на Wi-Fi укладывается в одну датаграмму ⇒ плоские
        // ~1%. Раньше здесь было 6 фрагментов и повышенная потеря.
        let announce = wifi.loss.packet_loss_p(SLIM_ANNOUNCE_WIRE_BYTES);
        assert!((announce - 0.01).abs() < 1e-9, "got {announce}");
    }
}
