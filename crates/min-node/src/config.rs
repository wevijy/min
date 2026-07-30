//! Схема и парсер TOML-конфига Min.
//!
//! Путь до файла резолвит caller (CLI — XDG, Android — `Context.getFilesDir()`).
//! Опциональный файл — если отсутствует, используются дефолты. Парсинг строгий:
//! неизвестные значения enum-полей (например `mode = "roaming"`) валят запуск,
//! чтобы пользователь явно увидел typo / non-supported feature.

use min_identity::ADDRESS_LEN;
use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use min_transport::IfacContext;
use serde::Deserialize;

/// Default `self_interval_secs` для `[announce]` — 240s (production-safe).
/// Зеркалит reference RNS default (240s): экономит трафик/батарею и не упирается
/// в announce-rate-cap на реальных деплоях (на Android `config.toml` отсутствует ⇒
/// в прод уходит именно эта compiled-константа). Dev-харнессы (Стенд А, e2e-тесты)
/// понижают значение явно через `[announce] self_interval_secs` в config.toml или
/// программно через `AnnounceConfig`, чтобы peer узнавал нас быстро.
pub const DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS: u64 = 240;
/// Default `rate_cap_percent` — 2% bandwidth. Зеркалит `Reticulum.py:ANNOUNCE_CAP = 2.0`.
pub const DEFAULT_ANNOUNCE_RATE_CAP_PERCENT: f32 = 2.0;
/// Default `capacity_bps` для rate-cap. 1 Mbps — разумно для Wi-Fi/Ethernet.
pub const DEFAULT_ANNOUNCE_CAPACITY_BPS: u64 = 1_000_000;
/// Default `window_secs` для rolling-window счётчика байт.
pub const DEFAULT_ANNOUNCE_WINDOW_SECS: u64 = 60;
/// Default `[path] ttl_secs` — 7 дней. Зеркалит `Transport.py:DESTINATION_TIMEOUT = 7*24*60*60`.
pub const DEFAULT_PATH_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Интервал GC-тика для path-table'а. 60 секунд: достаточно часто, чтобы TTL рабочий,
/// но не нагружает event loop.
pub const PATH_GC_INTERVAL_SECS: u64 = 60;

/// Default `[pathfinder] request_timeout_secs` — 15s. Зеркалит
/// `Transport.py:PATH_REQUEST_TIMEOUT = 15.0`.
pub const DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS: u64 = 15;

/// Default `[outbox] tick_interval_secs` — 10s. Период тика обработки pending
/// outbox-строк (transport-failure retry / manual resurrect). Production = 10s;
/// тесты понижают для детерминированной проверки BUG-1 (empty-payload race).
pub const DEFAULT_OUTBOX_TICK_INTERVAL_SECS: u64 = 10;

/// MSGR-DELIVERY: default `[outbox] unacked_deadline_secs` — 30s. Сколько ждём
/// delivery-ACK, прежде чем считать отправку потерянной и вернуть строку в
/// очередь на повтор. Совпадает по порядку с `RATCHET_PENDING_TTL` (30s) —
/// дольше любого разумного RTT в mesh (замер SIM-CAMPAIGN-1: TTFD 270-570ms,
/// сходимость ≤8 хопов 20-70ms), но достаточно коротко, чтобы повтор случился
/// в том же окне присутствия peer'а.
pub const DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS: u64 = 30;

/// MSGR-DELIVERY: default `[outbox] queue_ttl_secs` — 7 суток (решение
/// 2026-07-25). Сколько сообщение живёт в исходящей очереди, переживая
/// offline-окна peer'а, прежде чем стать честным «не доставлено». Покрывает
/// ночь без связи, поездку, разряженный телефон и локальный шатдаун.
/// Конфигурируемо не «на будущее», а чтобы симуляция могла проверить
/// истечение TTL за 300s прогона.
pub const DEFAULT_OUTBOX_QUEUE_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Default `[pathfinder] retry_grace_secs` — 5s. Зеркалит `pathfinder::PATHFINDER_G`.
pub const DEFAULT_PATHFINDER_RETRY_GRACE_SECS: u64 = 5;
/// Default `[pathfinder] retry_jitter_ms` — 500ms. Зеркалит `pathfinder::PATHFINDER_RW_MS`.
pub const DEFAULT_PATHFINDER_RETRY_JITTER_MS: u64 = 500;
/// Default `[pathfinder] retries` — 1 retry, всего 2 попытки. Зеркалит
/// `pathfinder::PATHFINDER_R`.
pub const DEFAULT_PATHFINDER_RETRIES: u32 = 1;

/// Top-level config. Все секции опциональные.
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub transport: TransportConfig,
    #[serde(default)]
    pub announce: AnnounceConfig,
    #[serde(default)]
    pub path: PathConfig,
    #[serde(default)]
    pub pathfinder: PathfinderConfig,
    #[serde(default)]
    pub outbox: OutboxConfig,
    #[serde(default)]
    pub propagation: PropagationConfig,
    #[serde(default)]
    pub interface: HashMap<String, InterfaceConfig>,
    #[serde(default)]
    pub ble: BleConfig,
}

/// Шаг 6 S5 (D7): BLE battery-профиль. Точные scan/advertise-интервалы
/// задаёт Android-сторона (`BleRadioManager`) по этому профилю —
/// `ble-reticulum` `power_mode` даёт только семантику, не мс.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum BlePowerMode {
    /// Continuous scan, discovery <5s — быстрее, дороже по батарее.
    Aggressive,
    /// Periodic ~5s (default) — баланс.
    #[default]
    Balanced,
    /// Minimal ~10s — экономия батареи, медленнее discovery.
    Saver,
}

impl BlePowerMode {
    /// Стабильная строка для FFI (Kotlin мапит в Scan/AdvertiseSettings).
    pub fn as_str(&self) -> &'static str {
        match self {
            BlePowerMode::Aggressive => "aggressive",
            BlePowerMode::Balanced => "balanced",
            BlePowerMode::Saver => "saver",
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, Default)]
#[serde(deny_unknown_fields, default)]
pub struct BleConfig {
    pub power_mode: BlePowerMode,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Никогда не форвардим чужой трафик (default, threat-model §Слой 2).
    #[default]
    Off,
    /// Релей-mode при `на зарядке + Wi-Fi + battery > 50%` (Briar pattern).
    /// На Linux dev (нет battery API) — behaves as `Off`.
    Auto,
    /// Всегда форвардим (явный opt-in).
    On,
}

#[derive(Debug, Deserialize, Clone, Copy, Default)]
#[serde(deny_unknown_fields, default)]
pub struct TransportConfig {
    pub mode: TransportMode,
}

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct AnnounceConfig {
    /// Период periodic self-announce.
    pub self_interval_secs: u64,
    /// Потолок bandwidth для announce'ов на интерфейсе, проценты.
    pub rate_cap_percent: f32,
    /// Предполагаемая capacity интерфейса в bits/sec (для расчёта rate-cap).
    /// Default 1 Mbps. Для LoRa/BLE снижать до реальной capacity.
    pub capacity_bps: u64,
    /// Скользящее окно для rolling-counter, секунды.
    pub window_secs: u64,
}

impl Default for AnnounceConfig {
    fn default() -> Self {
        Self {
            self_interval_secs: DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS,
            rate_cap_percent: DEFAULT_ANNOUNCE_RATE_CAP_PERCENT,
            capacity_bps: DEFAULT_ANNOUNCE_CAPACITY_BPS,
            window_secs: DEFAULT_ANNOUNCE_WINDOW_SECS,
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct PathConfig {
    /// TTL для записей path-table в секундах. Реcord старше TTL evict'ятся через GC.
    pub ttl_secs: u64,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_PATH_TTL_SECS,
        }
    }
}

/// Конфигурация resolver'а path-request'ов (in-loop state machine, Phase 3b).
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct PathfinderConfig {
    /// Сколько ждать ответа на одиночный PathRequest. Reference RNS:
    /// `Transport.py:PATH_REQUEST_TIMEOUT = 15s`.
    pub request_timeout_secs: u64,
    /// Базовый grace между retry-попытками. Reference: `pathfinder::PATHFINDER_G`.
    pub retry_grace_secs: u64,
    /// Дополнительный jitter (0..=value) к grace, ms. Reference: `PATHFINDER_RW_MS`.
    pub retry_jitter_ms: u64,
    /// Число retry-попыток после первой (всего PR-сендов = retries + 1).
    /// Reference: `PATHFINDER_R = 1`.
    pub retries: u32,
}

impl Default for PathfinderConfig {
    fn default() -> Self {
        Self {
            request_timeout_secs: DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS,
            retry_grace_secs: DEFAULT_PATHFINDER_RETRY_GRACE_SECS,
            retry_jitter_ms: DEFAULT_PATHFINDER_RETRY_JITTER_MS,
            retries: DEFAULT_PATHFINDER_RETRIES,
        }
    }
}

/// Конфигурация outbox-тика. Период обработки pending-строк (retry/resurrect).
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct OutboxConfig {
    /// Период тика обработки pending outbox-строк, секунды. Production 10s;
    /// минимум 1s (0 → tokio `interval` panic, clamp'ится в `node_loop`).
    pub tick_interval_secs: u64,
    /// MSGR-DELIVERY: сколько ждать delivery-ACK до повтора, секунды.
    /// См. [`DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS`].
    pub unacked_deadline_secs: u64,
    /// MSGR-DELIVERY: TTL исходящей очереди, секунды. По истечении строка
    /// становится `dead` → UI показывает «не доставлено».
    /// См. [`DEFAULT_OUTBOX_QUEUE_TTL_SECS`].
    pub queue_ttl_secs: u64,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            tick_interval_secs: DEFAULT_OUTBOX_TICK_INTERVAL_SECS,
            unacked_deadline_secs: DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS,
            queue_ttl_secs: DEFAULT_OUTBOX_QUEUE_TTL_SECS,
        }
    }
}

/// LXMF Propagation Node (Шаг 4.5). Оба поля default `false` —
/// узел НЕ propagation-нода и не enforce'ит stamps пока явно не включено.
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields, default)]
pub struct PropagationConfig {
    /// Узел работает как propagation-нода (принимает чужой LXMF в очередь
    /// store-and-forward и доставляет получателю при его Announce).
    pub enabled: bool,
    /// **Надгробие: включить нельзя, `true` валит загрузку конфига (PKT-F10).**
    ///
    /// Задумывалось как LXMF stamp-PoW на ingest'е propagation-ноды (SEC-2).
    /// После SEC-3 cutover'а нода принимает ТОЛЬКО opaque envelope, а
    /// `validate_pn_stamp` считает PoW над plaintext'ом LXMF — которого у ноды
    /// физически нет. Это не пробел, а тот самый privacy-инвариант SEC-3.
    /// Пока флаг молча игнорировался, `true` означал «спам принимается без
    /// единой проверки, а владелец считает защиту включённой».
    ///
    /// Поле оставлено надгробием, а не удалено, ровно ради сообщения: удали
    /// его — и оператор получил бы сухое «unknown field» без причины.
    /// Механизм-преемник (PoW над байтами конверта, wire-решение) — `PKT-F10b`.
    #[serde(deserialize_with = "deny_enforce_stamps")]
    pub enforce_stamps: bool,
    /// Hex (32 симв = 16 байт) destination-hash propagation-ноды, КУДА
    /// клиент пушит LXMF для оффлайн-получателя (Шаг 4.5 Phase 3 client-side).
    /// `None` = клиент не использует propagation (fail как раньше).
    pub node_dest_hex: Option<String>,
}

/// Отказ на `propagation.enforce_stamps = true` (PKT-F10).
///
/// Гейт стоит в десериализации, а не в [`Config::load_or_default`], намеренно:
/// `load_or_default` — не единственный вход (тесты и будущие caller'ы зовут
/// `toml::from_str` напрямую), а флаг обязан быть недостижим по ВСЕМ путям.
/// Ровно так же `known_dest_forget_unverified` держит своё условие в самом SQL.
fn deny_enforce_stamps<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    if bool::deserialize(deserializer)? {
        return Err(D::Error::custom(
            "propagation.enforce_stamps = true не поддерживается: propagation-нода \
             принимает только opaque SEC-3 envelope и не видит plaintext LXMF, \
             над которым считается stamp-PoW. Проверки нет и при `true` не было — \
             флаг молча игнорировался (PKT-F10). Убери строку из config.toml",
        ));
    }
    Ok(false)
}

impl PropagationConfig {
    /// Распарсить `node_dest_hex` в 16-байтный destination-hash.
    /// `None` если поле не задано / некорректный hex / не 16 байт.
    pub fn node_dest(&self) -> Option<[u8; ADDRESS_LEN]> {
        let h = self.node_dest_hex.as_ref()?;
        let bytes = hex::decode(h).ok()?;
        let arr: [u8; ADDRESS_LEN] = bytes.try_into().ok()?;
        Some(arr)
    }
}

/// Per-interface настройки. Сейчас только зарезервированное `mode = "full"`.
/// Полный `MODE_*` (Access Point / Roaming / Boundary / Gateway / Point-to-Point)
/// отложен до Шага 6 — см. memory `project_mode_star_deferred.md` и
/// `plans/reticulum-gap-analysis.md` §6.4.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    pub mode: InterfaceMode,
    /// Имя IFAC-сегмента сети (RNS `networkname`). IFAC активен при заданном
    /// name И/ИЛИ passphrase.
    #[serde(default)]
    pub network_name: Option<String>,
    /// Passphrase IFAC-сегмента (RNS `passphrase`).
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Размер IFAC-токена в БИТАХ (как в RNS-конфиге). `None` → дефолт
    /// интерфейса. Резолвится в байты через [`InterfaceConfig::ifac_size_bytes`].
    #[serde(default)]
    pub ifac_size: Option<u32>,
}

/// L0 deferral: только `Full`. Любое другое значение валит парсинг.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceMode {
    #[default]
    Full,
    // PointToPoint / AccessPoint / Roaming / Boundary / Gateway — добавим в Шаге 6.
}

impl InterfaceConfig {
    /// RNS `TCPInterface.DEFAULT_IFAC_SIZE` — 16 байт (Min = TCP-транспорт;
    /// `RNS/Interfaces/TCPInterface.py:77`).
    const DEFAULT_IFAC_SIZE_BYTES: usize = 16;
    /// RNS `IFAC_MIN_SIZE`(1 байт) × 8 — минимально принимаемый размер в битах
    /// (`Reticulum.py:148,721`).
    const IFAC_MIN_BITS: u32 = 8;

    /// IFAC включён, если задан `network_name` и/или `passphrase` (RNS:
    /// интерфейс получает IFAC при `ifac_netname` ИЛИ `ifac_netkey`).
    pub fn ifac_enabled(&self) -> bool {
        self.network_name.is_some() || self.passphrase.is_some()
    }

    /// Размер IFAC-токена в БАЙТАХ. RNS-семантика (`Reticulum.py:719-722`):
    /// конфиг в битах принимается лишь при `>= IFAC_MIN_SIZE*8`, хранится как
    /// `bits // 8`; иначе — дефолт интерфейса (TCP = 16 байт).
    pub fn ifac_size_bytes(&self) -> usize {
        match self.ifac_size {
            Some(bits) if bits >= Self::IFAC_MIN_BITS => (bits / 8) as usize,
            _ => Self::DEFAULT_IFAC_SIZE_BYTES,
        }
    }
}

impl Config {
    /// Загрузить конфиг из произвольного пути. Если файла нет — вернуть дефолты.
    ///
    /// Путь приходит снаружи: CLI резолвит XDG (`$XDG_CONFIG_HOME/min/config.toml`),
    /// Android FFI передаёт `Context.getFilesDir()/config.toml`.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let cfg: Self =
            toml::from_str(&text).with_context(|| format!("parse config {}", path.display()))?;
        Ok(cfg)
    }

    /// Резолвит node-global IFAC-контекст из первого интерфейса с заданным
    /// `network_name`/`passphrase`. `cfg.interface` пока инертен (per-iface
    /// routing отложен с MODE_*/multi-iface), поэтому ожидается ≤1 IFAC-
    /// интерфейс. `None` ⇒ IFAC выключен (байты на проводе как раньше —
    /// backward-compat). Деривация ключа = тот же `derive_ifac_key`, что
    /// golden-cross-тестится byte-exact против python-rns (Slice 1).
    pub fn resolve_ifac(&self) -> Option<IfacContext> {
        let iface = self.interface.values().find(|i| i.ifac_enabled())?;
        Some(IfacContext::new(
            iface.network_name.as_deref(),
            iface.passphrase.as_deref(),
            iface.ifac_size_bytes(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_string_yields_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::Off);
        assert_eq!(
            cfg.announce.self_interval_secs,
            DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS
        );
        assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6);
        assert_eq!(cfg.announce.capacity_bps, DEFAULT_ANNOUNCE_CAPACITY_BPS);
        assert_eq!(cfg.announce.window_secs, DEFAULT_ANNOUNCE_WINDOW_SECS);
        assert_eq!(cfg.path.ttl_secs, DEFAULT_PATH_TTL_SECS);
        assert_eq!(
            cfg.pathfinder.request_timeout_secs,
            DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS
        );
        assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
        assert_eq!(
            cfg.outbox.tick_interval_secs,
            DEFAULT_OUTBOX_TICK_INTERVAL_SECS
        );
        assert!(!cfg.propagation.enabled);
        assert!(!cfg.propagation.enforce_stamps);
        assert!(cfg.propagation.node_dest_hex.is_none());
        assert!(cfg.propagation.node_dest().is_none());
        assert!(cfg.interface.is_empty());
    }

    #[test]
    fn enforce_stamps_true_is_rejected_at_load() {
        // PKT-F10: до правки это парсилось в `true` и молча ничего не делало —
        // владелец узла считал анти-спам включённым, а очередь принимала всё.
        // Проверки нет и быть не может (нода не видит plaintext), поэтому
        // единственный честный исход — отказ загрузки с объяснением.
        let err = toml::from_str::<Config>("[propagation]\nenforce_stamps = true")
            .expect_err("enforce_stamps = true обязан валить парсинг");
        let msg = err.to_string();
        assert!(
            msg.contains("opaque SEC-3 envelope"),
            "ошибка обязана называть ПРИЧИНУ, а не просто 'invalid value': {msg}"
        );

        // `false` остаётся валидным: это ровно то, что происходит на деле,
        // и старые конфиги с явным `false` ломать не за что.
        let ok: Config = toml::from_str("[propagation]\nenforce_stamps = false").unwrap();
        assert!(!ok.propagation.enforce_stamps);
    }

    #[test]
    fn outbox_section_parses() {
        let cfg: Config = toml::from_str(r#"outbox.tick_interval_secs = 1"#).unwrap();
        assert_eq!(cfg.outbox.tick_interval_secs, 1);
        // прочие секции — дефолты
        assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
    }

    #[test]
    fn propagation_section_parses() {
        let cfg: Config =
            toml::from_str("[propagation]\nenabled = true\nenforce_stamps = false").unwrap();
        assert!(cfg.propagation.enabled);
        assert!(!cfg.propagation.enforce_stamps);
        // partial: только enabled → enforce_stamps дефолт false
        let p: Config = toml::from_str(r#"propagation.enabled = true"#).unwrap();
        assert!(p.propagation.enabled);
        assert!(!p.propagation.enforce_stamps);

        // node_dest_hex: валидный hex → Some(адрес).
        let nd: Config = toml::from_str(
            r#"propagation.node_dest_hex = "0123456789abcdef0123456789abcdef0123456789abcdef""#,
        )
        .unwrap();
        assert_eq!(
            nd.propagation.node_dest(),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
            ])
        );
        // невалидный hex / неверная длина → None (клиент просто не пушит).
        let bad: Config = toml::from_str(r#"propagation.node_dest_hex = "zz""#).unwrap();
        assert!(bad.propagation.node_dest().is_none());
        let short: Config = toml::from_str(r#"propagation.node_dest_hex = "0123""#).unwrap();
        assert!(short.propagation.node_dest().is_none());
    }

    #[test]
    fn pathfinder_section_parses() {
        let cfg: Config = toml::from_str(
            r#"
            [pathfinder]
            request_timeout_secs = 2
            retry_grace_secs = 0
            retry_jitter_ms = 0
            retries = 0
        "#,
        )
        .unwrap();
        assert_eq!(cfg.pathfinder.request_timeout_secs, 2);
        assert_eq!(cfg.pathfinder.retry_grace_secs, 0);
        assert_eq!(cfg.pathfinder.retry_jitter_ms, 0);
        assert_eq!(cfg.pathfinder.retries, 0);
    }

    #[test]
    fn pathfinder_partial_keeps_other_defaults() {
        let cfg: Config = toml::from_str(r#"pathfinder.request_timeout_secs = 30"#).unwrap();
        assert_eq!(cfg.pathfinder.request_timeout_secs, 30);
        assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
    }

    #[test]
    fn full_example_parses() {
        let toml_text = r#"
            [transport]
            mode = "on"

            [announce]
            self_interval_secs = 60
            rate_cap_percent = 5.0

            [path]
            ttl_secs = 3600

            [interface.wlan0]
            mode = "full"
        "#;
        let cfg: Config = toml::from_str(toml_text).unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::On);
        assert_eq!(cfg.announce.self_interval_secs, 60);
        assert!((cfg.announce.rate_cap_percent - 5.0).abs() < 1e-6);
        assert_eq!(cfg.path.ttl_secs, 3600);
        let wlan0 = cfg.interface.get("wlan0").expect("wlan0 section");
        assert_eq!(wlan0.mode, InterfaceMode::Full);
    }

    #[test]
    fn transport_mode_auto_parses() {
        let cfg: Config = toml::from_str(r#"transport.mode = "auto""#).unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::Auto);
    }

    #[test]
    fn ble_power_mode_default_is_balanced() {
        let cfg = Config::default();
        assert_eq!(cfg.ble.power_mode, BlePowerMode::Balanced);
        assert_eq!(cfg.ble.power_mode.as_str(), "balanced");
    }

    #[test]
    fn ble_power_mode_parses_and_rejects_unknown() {
        let cfg: Config = toml::from_str(r#"ble.power_mode = "saver""#).unwrap();
        assert_eq!(cfg.ble.power_mode, BlePowerMode::Saver);
        assert_eq!(cfg.ble.power_mode.as_str(), "saver");
        let agg: Config = toml::from_str(r#"ble.power_mode = "aggressive""#).unwrap();
        assert_eq!(agg.ble.power_mode, BlePowerMode::Aggressive);
        assert!(toml::from_str::<Config>(r#"ble.power_mode = "turbo""#).is_err());
    }

    #[test]
    fn unknown_transport_mode_rejected() {
        let err = toml::from_str::<Config>(r#"transport.mode = "always""#).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("always") || msg.to_lowercase().contains("unknown"),
            "unhelpful error: {msg}"
        );
    }

    #[test]
    fn unknown_interface_mode_rejected_l0() {
        // L0 deferral: пока поддерживается ТОЛЬКО "full". Любое другое значение —
        // ошибка парсинга, чтобы пользователь увидел что фича не реализована.
        let err = toml::from_str::<Config>(
            r#"[interface.x]
mode = "roaming""#,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("roaming") || msg.to_lowercase().contains("unknown"),
            "unhelpful error: {msg}"
        );
    }

    #[test]
    fn unknown_section_rejected() {
        // deny_unknown_fields ловит typo в названии секции.
        let err = toml::from_str::<Config>(
            r#"
            [transprt]
            mode = "off"
        "#,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("transprt") || msg.to_lowercase().contains("unknown"));
    }

    #[test]
    fn multiple_interface_sections() {
        let toml_text = r#"
            [interface.wlan0]
            mode = "full"

            [interface.eth0]
            mode = "full"
        "#;
        let cfg: Config = toml::from_str(toml_text).unwrap();
        assert_eq!(cfg.interface.len(), 2);
    }

    #[test]
    fn ifac_fields_parse() {
        let cfg: Config = toml::from_str(
            r#"[interface.seg]
mode = "full"
network_name = "testnet"
passphrase = "secret"
ifac_size = 64"#,
        )
        .unwrap();
        let seg = cfg.interface.get("seg").expect("seg section");
        assert_eq!(seg.network_name.as_deref(), Some("testnet"));
        assert_eq!(seg.passphrase.as_deref(), Some("secret"));
        assert!(seg.ifac_enabled());
        assert_eq!(seg.ifac_size_bytes(), 8); // 64 бит / 8
    }

    #[test]
    fn ifac_absent_defaults_tcp16() {
        // Только mode → IFAC выключен, размер = TCP DEFAULT_IFAC_SIZE (16 байт).
        let cfg: Config = toml::from_str(
            r#"[interface.x]
mode = "full""#,
        )
        .unwrap();
        let x = cfg.interface.get("x").unwrap();
        assert_eq!(x.network_name, None);
        assert_eq!(x.passphrase, None);
        assert!(!x.ifac_enabled());
        assert_eq!(x.ifac_size_bytes(), 16);
    }

    #[test]
    fn ifac_size_bits_to_bytes() {
        for (bits, bytes) in [(128u32, 16usize), (64, 8)] {
            let cfg: Config = toml::from_str(&format!(
                "[interface.s]\nmode = \"full\"\npassphrase = \"p\"\nifac_size = {bits}"
            ))
            .unwrap();
            assert_eq!(cfg.interface.get("s").unwrap().ifac_size_bytes(), bytes);
        }
    }

    #[test]
    fn ifac_size_below_min_falls_back() {
        // RNS-гейт: принимается лишь >= IFAC_MIN_SIZE*8 (=8 бит); иначе default.
        let cfg: Config = toml::from_str(
            r#"[interface.s]
mode = "full"
passphrase = "p"
ifac_size = 4"#,
        )
        .unwrap();
        assert_eq!(cfg.interface.get("s").unwrap().ifac_size_bytes(), 16);
    }

    #[test]
    fn ifac_enabled_with_only_passphrase() {
        // RNS: IFAC активен при netname ИЛИ netkey — passphrase в одиночку годится.
        let cfg: Config =
            toml::from_str("[interface.s]\nmode = \"full\"\npassphrase = \"only\"").unwrap();
        assert!(cfg.interface.get("s").unwrap().ifac_enabled());
    }

    #[test]
    fn resolve_ifac_none_without_segment() {
        // Нет ifac-интерфейса → None (IFAC выкл, wire backward-compat).
        let cfg: Config = toml::from_str("[interface.x]\nmode = \"full\"").unwrap();
        assert!(cfg.resolve_ifac().is_none());
        assert!(Config::default().resolve_ifac().is_none());
    }

    #[test]
    fn resolve_ifac_some_when_enabled() {
        // Интерфейс с network_name/passphrase → Some(IfacContext).
        let cfg: Config = toml::from_str(
            "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\nifac_size = 128",
        )
        .unwrap();
        assert!(cfg.resolve_ifac().is_some());
    }

    #[test]
    fn announce_default_is_production_safe() {
        // PROD-NET-ANNOUNCE-DEFAULT: compiled-дефолт (то, что уходит в прод на
        // Android, где config.toml отсутствует) = 240s, зеркалит RNS-стандарт.
        assert_eq!(DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS, 240);
        assert_eq!(Config::default().announce.self_interval_secs, 240);
        assert_eq!(
            toml::from_str::<Config>("")
                .unwrap()
                .announce
                .self_interval_secs,
            240
        );
        // config-file override всё ещё побеждает дефолт (Стенд А полагается на это).
        let dev: Config = toml::from_str(r#"announce.self_interval_secs = 10"#).unwrap();
        assert_eq!(dev.announce.self_interval_secs, 10);
    }

    #[test]
    fn partial_announce_section_keeps_other_defaults() {
        let cfg: Config = toml::from_str(r#"announce.self_interval_secs = 30"#).unwrap();
        assert_eq!(cfg.announce.self_interval_secs, 30);
        assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6); // default
    }
}
