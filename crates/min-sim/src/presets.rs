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

    /// LoRa: ~500ms, ~5 кбит/с, 5% потерь, жёсткий MTU 255 (без
    /// фрагментации — RNS сам держит пакеты < MTU).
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
