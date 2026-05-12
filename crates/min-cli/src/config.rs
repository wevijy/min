//! `~/.config/min/config.toml` schema + loader.
//!
//! Опциональный файл — если отсутствует, используются дефолты. Парсинг строгий:
//! неизвестные значения enum-полей (например `mode = "roaming"`) валят запуск,
//! чтобы пользователь явно увидел typo / non-supported feature.

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Deserialize;

/// Default `self_interval_secs` для `[announce]` — 10s. Dev-friendly: peer узнаёт нас быстро.
/// Reference RNS default = 240s (production). Документировать что для production'а нужно повышать.
pub const DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS: u64 = 10;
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
    pub interface: HashMap<String, InterfaceConfig>,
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

/// Per-interface настройки. Сейчас только зарезервированное `mode = "full"`.
/// Полный `MODE_*` (Access Point / Roaming / Boundary / Gateway / Point-to-Point)
/// отложен до Шага 6 — см. memory `project_mode_star_deferred.md` и
/// `plans/reticulum-gap-analysis.md` §6.4.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    pub mode: InterfaceMode,
}

/// L0 deferral: только `Full`. Любое другое значение валит парсинг.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceMode {
    #[default]
    Full,
    // PointToPoint / AccessPoint / Roaming / Boundary / Gateway — добавим в Шаге 6.
}

/// Канонический путь конфига: `$XDG_CONFIG_HOME/min/config.toml`
/// (или `~/.config/min/config.toml`).
pub fn config_path() -> Result<PathBuf> {
    let base = dirs::config_dir()
        .ok_or_else(|| anyhow::anyhow!("не удалось определить config dir"))?;
    Ok(base.join("min").join("config.toml"))
}

/// Загрузить конфиг с диска. Если файла нет — вернуть дефолты.
pub fn load_or_default() -> Result<Config> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(Config::default());
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("read config {}", path.display()))?;
    let cfg: Config = toml::from_str(&text)
        .with_context(|| format!("parse config {}", path.display()))?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_string_yields_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::Off);
        assert_eq!(cfg.announce.self_interval_secs, 10);
        assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6);
        assert_eq!(cfg.announce.capacity_bps, DEFAULT_ANNOUNCE_CAPACITY_BPS);
        assert_eq!(cfg.announce.window_secs, DEFAULT_ANNOUNCE_WINDOW_SECS);
        assert_eq!(cfg.path.ttl_secs, DEFAULT_PATH_TTL_SECS);
        assert!(cfg.interface.is_empty());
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
        let err =
            toml::from_str::<Config>(r#"[interface.x]
mode = "roaming""#)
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
    fn partial_announce_section_keeps_other_defaults() {
        let cfg: Config = toml::from_str(r#"announce.self_interval_secs = 30"#).unwrap();
        assert_eq!(cfg.announce.self_interval_secs, 30);
        assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6); // default
    }
}
