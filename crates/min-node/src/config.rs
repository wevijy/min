// SPDX-License-Identifier: Apache-2.0
//! Схема и парсер TOML-конфига Min.
//!
//! Путь до файла резолвит caller (CLI — XDG, Android — `Context.getFilesDir()`).
//! Опциональный файл — если отсутствует, используются дефолты. Парсинг строгий:
//! неизвестные значения enum-полей (например `mode = "roaming"`) валят запуск,
//! чтобы пользователь явно увидел typo / non-supported feature.

use min_identity::ADDRESS_LEN;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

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

/// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: default
/// `[outbox] offline_handoff_after_attempts` — **1**, то есть после ОДНОГО
/// безответного повтора delivery-тика (≈60 с от отправки: окно ACK'а 30 с +
/// первый backoff 30 с) сообщение дополнительно уезжает офлайн-конвертом на
/// propagation-ноду.
///
/// **Почему вообще по числу попыток, а не по состоянию сессии.** Признака
/// «пир ушёл» у отправителя нет: MLS-сессия остаётся `is_established`, а Link
/// живёт в реестре ещё `STALE_TIME + STALE_GRACE` = 725 с после того, как
/// собеседник пропал. Единственная улика — молчание, то есть неприход ACK'а.
///
/// **Почему 1, и почему это гипотеза, а не вывод.** Симметрия с уже принятым
/// решением: незнакомому пиру офлайн-плечо достаётся через
/// `SECURE_SEND_ESTABLISH_TTL` = 30 с, а здесь к тем же 30 с добавляется одно
/// окно ожидания ACK'а, которого в том случае не было. Цена ошибки в меньшую
/// сторону — лишний штамп + Link + Resource на ноду для сообщения, которое
/// доехало бы следующим прямым повтором; в большую — сообщение не попадает на
/// ноду вовсе, если отправитель уйдёт из сети раньше. Значение — ручка ровно
/// затем, чтобы его мерили кампанией, а не выбирали на вкус.
///
/// `0` = передавать на первом же безответном тике. Порог выше любого
/// достижимого за `queue_ttl_secs` числа попыток фактически выключает плечо —
/// именно этим и пользуется контрфакт-рука симулятора
/// (`--set node_config.offline_handoff_after_attempts=1000`).
pub const DEFAULT_OUTBOX_OFFLINE_HANDOFF_AFTER_ATTEMPTS: u32 = 1;

/// `DELIVERY-REDRIVE-POLICY`: что делает announce вернувшегося пира с его
/// строками очереди. Дефолт — [`RedriveOnAnnounce::All`], то есть поведение,
/// которое было до появления ручки.
pub const DEFAULT_OUTBOX_REDRIVE_ON_ANNOUNCE: RedriveOnAnnounce = RedriveOnAnnounce::All;
/// Default `[pathfinder] retry_grace_secs` — 5s. Зеркалит `pathfinder::PATHFINDER_G`.
pub const DEFAULT_PATHFINDER_RETRY_GRACE_SECS: u64 = 5;
/// Default `[pathfinder] retry_jitter_ms` — 500ms. Зеркалит `pathfinder::PATHFINDER_RW_MS`.
pub const DEFAULT_PATHFINDER_RETRY_JITTER_MS: u64 = 500;
/// Default `[pathfinder] retries` — 1 retry, всего 2 попытки. Зеркалит
/// `pathfinder::PATHFINDER_R`.
pub const DEFAULT_PATHFINDER_RETRIES: u32 = 1;

/// `PKT-F1`: default `[resource] proof_knocks` — потолок стуков по молчащему
/// `RESOURCE_PRF`. Значение живёт в `min-resource` (там же, где сам механизм и
/// его деривация), здесь только зеркалится, чтобы не появилось второго числа.
pub const DEFAULT_RESOURCE_PROOF_KNOCKS: u32 = min_resource::consts::MAX_PROOF_KNOCKS;

/// `TRANSPORT-BATTERY-AWARE`: default `[power] stale_after_mins`. Android's
/// push loop re-sends a reading every 1-2 minutes (see the FFI/Kotlin call
/// sites); this stays comfortably above that cadence so a couple of missed
/// pushes under scheduling jitter don't flip relay off, while a genuinely
/// backgrounded/killed app still goes stale within a few minutes rather than
/// relaying on a day-old reading.
pub const DEFAULT_POWER_STALE_AFTER_MINS: u64 = 5;

/// Top-level config. Все секции опциональные.
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub resource: ResourceConfig,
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
    pub ratchet: RatchetConfig,
    #[serde(default)]
    pub propagation: PropagationConfig,
    #[serde(default)]
    pub interface: HashMap<String, InterfaceConfig>,
    #[serde(default)]
    pub ble: BleConfig,
    #[serde(default)]
    pub auto_iface: AutoIfaceConfig,
    #[serde(default)]
    pub power: PowerConfig,
    #[serde(default)]
    pub link_pq: LinkPqConfig,
    #[serde(default)]
    pub channels: ChannelsConfig,
    #[serde(default)]
    pub bundle_serve: BundleServeConfig,
}

/// `CHANNEL-S7`: default `[channels] card_stamp_cost`, about
/// 2^13 attempts. Fixed by measurement (2026-09-27,
/// `examples/card_stamp_cost.rs`): a Redmi Note 8 Pro pays 11.1 s on
/// average, cost 14 would be 22.2 s; the user's ceiling is 15 s.
pub const DEFAULT_CARD_STAMP_COST: u32 = 13;

/// Секция `[channels]`.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct ChannelsConfig {
    /// Work a found channel's card stamp must carry before it enters the
    /// found list ([`crate::channel_card::card_stamp_valid`]). `0` checks
    /// nothing.
    pub card_stamp_cost: u32,
}

impl Default for ChannelsConfig {
    fn default() -> Self {
        Self {
            card_stamp_cost: DEFAULT_CARD_STAMP_COST,
        }
    }
}

/// TASK-170 §3.0: default `[bundle_serve] window_secs`, `BUNDLE_SERVE_WINDOW`.
pub const DEFAULT_BUNDLE_SERVE_WINDOW_SECS: u64 = 10 * 60;
/// `BUNDLE_SERVE_SELF_PER_HOP`: each answer about itself costs a fresh
/// ML-DSA signature and a Resource of about 5 KB.
pub const DEFAULT_BUNDLE_SERVE_SELF_PER_HOP: u32 = 16;
/// Answers per Link to an asker the Link did not identify.
pub const DEFAULT_BUNDLE_SERVE_ANSWERS_PER_LINK: u32 = 16;
/// `BUNDLE_SERVE_CLIENT_BYTES`, about 1100 bundles: a group of 1000 is
/// pulled in one go.
pub const DEFAULT_BUNDLE_SERVE_CLIENT_BYTES: u64 = 8_000_000;
/// `BUNDLE_SERVE_NODE_BYTES`, 64 MiB, after `DEFAULT_MAX_INCOMING_BYTES_GLOBAL`
/// (`resource_budget.rs`): an identity is cheap, so per-client budgets alone
/// bound nothing.
pub const DEFAULT_BUNDLE_SERVE_NODE_BYTES: u64 = 64 * 1024 * 1024;
/// A phone's answers about members of its groups per Link.
pub const DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS_PER_LINK: u32 = 16;
/// A phone's answers about members of its groups in all, about 450 KB.
pub const DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS: u32 = 64;

/// Section `[bundle_serve]`: what a node answers about bundles per window
/// (plan `pq-pair-envelope.md` §3.0, "serve limits"). The numbers are
/// initial; arm (е) closes them.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct BundleServeConfig {
    pub window_secs: u64,
    /// Answers about this node's own address, per previous hop.
    pub self_per_hop: u32,
    /// Answers about clients per Link to an unidentified asker.
    pub answers_per_link: u32,
    /// Bytes about clients per identified asker.
    pub client_bytes: u64,
    /// Bytes about clients the node serves in all.
    pub node_bytes: u64,
    /// Answers about members of this node's groups per Link.
    pub member_answers_per_link: u32,
    /// Answers about members of this node's groups in all.
    pub member_answers: u32,
}

impl Default for BundleServeConfig {
    fn default() -> Self {
        Self {
            window_secs: DEFAULT_BUNDLE_SERVE_WINDOW_SECS,
            self_per_hop: DEFAULT_BUNDLE_SERVE_SELF_PER_HOP,
            answers_per_link: DEFAULT_BUNDLE_SERVE_ANSWERS_PER_LINK,
            client_bytes: DEFAULT_BUNDLE_SERVE_CLIENT_BYTES,
            node_bytes: DEFAULT_BUNDLE_SERVE_NODE_BYTES,
            member_answers_per_link: DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS_PER_LINK,
            member_answers: DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS,
        }
    }
}

/// The `[link_pq]` section — `LINK-PQ-UPGRADE`.
///
/// In the first slice the upgrade runs on the node's own `lxmf.propagation`
/// destination only; this section tunes it, it does not choose where it runs.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct LinkPqConfig {
    /// Versions of the upgrade this node takes as R and offers as I
    /// (`accepted_versions`, at I also `supported_versions`, §3.8). Empty
    /// turns the upgrade off: R admits no `ANNOUNCE`, I fails with
    /// `no_common_version` before any Link. Versions outside `1..=8` are
    /// ignored with a warning.
    pub accepted_versions: Vec<u8>,
    /// §6.4: a verified peer claim spends the claimed peer's own budget, not
    /// the anonymous one. `false` puts every M1 on the anonymous budget of its
    /// previous hop (the control arm of N14).
    pub separate_peer_budget: bool,
}

impl Default for LinkPqConfig {
    fn default() -> Self {
        Self {
            accepted_versions: vec![min_ratchet::link_upgrade::LINK_PQ_UPGRADE_V1],
            separate_peer_budget: true,
        }
    }
}

impl LinkPqConfig {
    /// [`Self::accepted_versions`] as the bitmask the protocol carries.
    pub fn versions(&self) -> min_ratchet::link_upgrade::VersionSet {
        use min_ratchet::link_upgrade::{VersionSet, LINK_PQ_MAX_VERSION};
        self.accepted_versions
            .iter()
            .fold(VersionSet::EMPTY, |set, &version| {
                if (1..=LINK_PQ_MAX_VERSION).contains(&version) {
                    set.with(version)
                } else {
                    tracing::warn!(version, "link_pq.accepted_versions: out of range, ignored");
                    set
                }
            })
    }
}

/// Секция `[auto_iface]` — параметры Wi-Fi-плеча (multicast peer discovery).
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AutoIfaceConfig {
    /// Peering-группа: произвольная строка, из которой считаются И
    /// multicast-адрес, И peering hash. Не задана — публичная константа RNS
    /// `b"reticulum"` ([`min_transport::auto_iface::DEFAULT_GROUP_ID`]),
    /// то есть слышны все соседи по L2, кто её знает.
    ///
    /// Это **не аутентификация**: группа передаётся в открытом виде и
    /// подбирается перебором. Она даёт сегментацию — «два стенда на одном
    /// коммутаторе не видят друг друга», — а не приватность. Приватность на
    /// data-плече даёт IFAC (`[interface.*]`), и одно другого не заменяет.
    pub group_id: Option<String>,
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
    /// Всегда форвардим (явный opt-in).
    ///
    /// `"auto"` — исторический псевдоним этого же режима, батарейного условия
    /// нет. Отдельный вариант обещал Briar-паттерн («на зарядке + Wi-Fi +
    /// battery > 50%»), но условие не было реализовано нигде, а замер трёх рук
    /// на одной сцене (`ble_relay_e2e`) показал `on` и `auto` неразличимыми
    /// (1.82 с обе) при полном отсутствии доставки на `off`. Алиас оставлен,
    /// чтобы существующий конфиг с `mode = "auto"` не перестал парситься.
    #[serde(alias = "auto")]
    On,
}

#[derive(Debug, Deserialize, Clone, Copy, Default)]
#[serde(deny_unknown_fields, default)]
pub struct TransportConfig {
    pub mode: TransportMode,
}

/// `TRANSPORT-BATTERY-AWARE`: gentle-relay power config. Independent of
/// `TransportMode` (`TRANSPORT-AUTO-NO-BATTERY-GATE` kept `"auto"` a bare
/// alias of `"on"` — no battery condition lives in the mode enum); this is
/// the second, orthogonal gate `node::power::should_relay` ANDs with it.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct PowerConfig {
    /// Platform fact, not a user preference — see [`crate::power::Platform`].
    /// `#[serde(skip)]`: no `config.toml` key sets this (`deny_unknown_fields`
    /// rejects an attempted `platform = "..."` as unknown); the binary
    /// embedding this crate sets it (`min-ffi::finalize_start` forces
    /// `HasBattery` on every Android node start).
    #[serde(skip)]
    pub platform: crate::power::Platform,
    /// How long a pushed `NodeCommand::SetPowerState` reading stays valid
    /// before it is stale ⇒ unknown ⇒ fail-closed. Only matters for
    /// `Platform::HasBattery` — `NoBattery` is never gated.
    pub stale_after_mins: u64,
}

impl Default for PowerConfig {
    fn default() -> Self {
        Self {
            platform: crate::power::Platform::NoBattery,
            stale_after_mins: DEFAULT_POWER_STALE_AFTER_MINS,
        }
    }
}

/// `PKT-F1`: политика починки одноразового `RESOURCE_PRF`.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct ResourceConfig {
    /// Сколько раз отправитель, отдавший все part'ы, «стучит» повтором
    /// последнего part'а, не дождавшись proof'а. `0` — механизм выключен
    /// целиком (ни стуков, ни TIME_WAIT-следов у приёмника).
    ///
    /// Конфигурируемо не «на будущее»: правка ДОБАВЛЯЕТ пакеты, а сцена может
    /// быть ограничена эфиром — тумблер это и рука замера (контрфакт), и
    /// способ отключить механизм там, где он вредит.
    pub proof_knocks: u32,
    /// `LINK-BUDGET-PRODUCT`: глобальный потолок ОДНОВРЕМЕННО объявленных байт
    /// входящих Resource'ов узла, поверх per-Link `MAX_INCOMING_BYTES`. `0` —
    /// потолок снят (контрфактная рука замера). Дефолт —
    /// [`crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_GLOBAL`] (64 МиБ);
    /// **не** `0`, потому что Android живёт на `Config::default()`.
    pub max_incoming_bytes_global: usize,
    /// `PROP-TRANSFER-LIMITS-UNPORTED` (накопительная половина): ставка
    /// впитывания объявленных байт входящих Resource'ов, байт/с — token
    /// bucket поверх [`Self::max_incoming_bytes_global`]. Ограничивает
    /// повторные завершённые передачи (N × 8 МиБ подряд), которые
    /// одновременный потолок не видит. `0` — ставка снята (контрфакт). Дефолт
    /// — [`crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_PER_SEC`]
    /// (1 МиБ/с); **не** `0` по той же причине, что и потолок.
    pub max_incoming_bytes_per_sec: u64,
}

impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            proof_knocks: DEFAULT_RESOURCE_PROOF_KNOCKS,
            max_incoming_bytes_global: crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_GLOBAL,
            max_incoming_bytes_per_sec: crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_PER_SEC,
        }
    }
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
    /// The endpoint a wrapped server node puts in its
    /// self-announce. Set by `min run --listen … --public-endpoint`, never
    /// read from `config.toml`: the key in it belongs to the node's state.
    #[serde(skip)]
    pub endpoint: Option<crate::profile::EndpointHint>,
}

impl Default for AnnounceConfig {
    fn default() -> Self {
        Self {
            self_interval_secs: DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS,
            rate_cap_percent: DEFAULT_ANNOUNCE_RATE_CAP_PERCENT,
            capacity_bps: DEFAULT_ANNOUNCE_CAPACITY_BPS,
            window_secs: DEFAULT_ANNOUNCE_WINDOW_SECS,
            endpoint: None,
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

/// `DELIVERY-REDRIVE-POLICY`: три руки одного механизма «пир объявился —
/// не жди backoff'а».
///
/// Механизм существует в коде дважды и живёт по разным правилам: путь announce
/// снимает backoff со ВСЕХ `in_flight`-строк пира, путь появления сессии — лишь
/// с тех, что уже провалили дедлайн (`attempts > 1`). Разница ровно в строках,
/// у которых окно ожидания ACK'а ещё не истекло: их повтор — это второй
/// экземпляр сообщения, ACK на первое ещё в пути.
///
/// Какая из рук верна — вопрос замера, а не чтения кода, поэтому обе (и
/// контрфакт «механизма нет») выведены в конфиг: `--set
/// node_config.redrive_on_announce=retried` в кампании симулятора.
///
/// **Замер 2026-08-12, чем и решено.** Все руки одним бинарём, `--jobs 1`
/// (при 8 потоках прибор врёт — `SIM-GATE-LOAD-SENSITIVITY`).
///
/// `lossy_sweep` (2 узла, 10% потерь, 40 прогонов на руку) — единственная
/// сцена, где руки расходятся по ДОСТАВКЕ:
/// ```text
///   рука      доставка (среднее)   худший прогон   кадров
///   all       0.987                0.950           353
///   retried   0.932                0.733           342
///   off       0.913                0.517           338
/// ```
/// Выигрыш широкой руки не в медиане (та у всех ≈0.95), а в хвосте: под
/// потерями теряется сам ACK, и строка с ещё «открытым» окном на деле уже
/// осиротела — узкая рука ждёт полный backoff впустую.
///
/// Цена широкого захвата там, где ACK доходит: `churn_cold` +26 копий тел (+14% к
/// `ctx.ratchet`), `chat_then_peer_left` +52 кадра (одна подтянутая строка
/// тянет за собой лишний Link-handshake и целый Resource-перенос) — при
/// доставке 1.000 у всех трёх рук. Доставку эта цена не роняет нигде, включая
/// плотную радио-сцену `ble_sparse` (30 узлов, коллизии 14%): 0.047 против
/// 0.053 при перекрывающихся разбросах — руки там неотличимы.
///
/// Контрфакт `off` заодно доказал, что механизм нужен как таковой:
/// `churn_direct` p95 66 с → 56 с, и это даёт уже узкая рука.
///
/// Отсюда дефолт остался `All`: доставка под потерями дороже лишних копий на
/// тихой сцене. Пересматривать — тем же замером, а не рассуждением.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RedriveOnAnnounce {
    /// Снять backoff со всех `in_flight`-строк пира, включая те, чьё ACK-окно
    /// ещё открыто. Быстрое восстановление ценой возможных дублей на wire.
    #[default]
    All,
    /// Снять backoff только со строк, уже проваливших хотя бы один дедлайн
    /// (`attempts > 1`) — ACK-окно неприкосновенно. То же правило, что на пути
    /// появления сессии (`PKT-F19`).
    Retried,
    /// Контрфакт-рука: announce очередь не трогает вовсе, работает только
    /// лестница `delivery_backoff_ms` (30 с → 60 с → … → час).
    Off,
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
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: сколько безответных повторов
    /// стерпеть, прежде чем дополнительно отдать сообщение propagation-ноде.
    /// См. [`DEFAULT_OUTBOX_OFFLINE_HANDOFF_AFTER_ATTEMPTS`].
    pub offline_handoff_after_attempts: u32,
    /// `DELIVERY-REDRIVE-POLICY`: что announce пира делает с его очередью.
    /// См. [`RedriveOnAnnounce`].
    pub redrive_on_announce: RedriveOnAnnounce,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            tick_interval_secs: DEFAULT_OUTBOX_TICK_INTERVAL_SECS,
            unacked_deadline_secs: DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS,
            queue_ttl_secs: DEFAULT_OUTBOX_QUEUE_TTL_SECS,
            offline_handoff_after_attempts: DEFAULT_OUTBOX_OFFLINE_HANDOFF_AFTER_ATTEMPTS,
            redrive_on_announce: DEFAULT_OUTBOX_REDRIVE_ON_ANNOUNCE,
        }
    }
}

/// `COLD-START-STALL-UNDER-LOSS`: снимать ли handshake сразу по исчерпании
/// ретрансмитов его стадии. Дефолт — да; `false` оставлен как контрфактная
/// рука замера, а не как режим для продакшна.
pub const DEFAULT_RATCHET_HANDSHAKE_FAIL_FAST: bool = true;

/// `COLD-START-STALL-UNDER-LOSS`: сколько ЕЩЁ ждать после исчерпания
/// ретрансмитов стадии, прежде чем снять запись.
///
/// Ноль по умолчанию, и это не «на всякий случай»: ручка нужна двум замерам —
/// фиктивной руке (снос в те же ~29 с, что и TTL: она отделяет «разблокировали
/// очередь» от «пересдали жребий потерь») и медленным каналам, где ответ пира
/// физически не успевает в окно стадии.
pub const DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS: u64 = 0;

/// `SIM-AB-SPLIT-NO-CONFIG-LEVER`: тянуть часть Б PQ-бандла сразу вместе с
/// частью А, а не только по `prekey_wanted_is_set` (реальному намерению
/// писать этому пиру). Дефолт — `false` (ленивая подтяжка, `BUNDLE-B-LAZY-PULL`
/// остаётся поведением по умолчанию); `true` — рука A/B-замера, платящая
/// частью Б за каждого пира, включая тех, кому писать не собираются.
pub const DEFAULT_PQ_BUNDLE_EAGER_PREKEY: bool = false;

/// Настройки 1-1 secure-сессии (MLS-handshake).
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct RatchetConfig {
    /// `COLD-START-STALL-UNDER-LOSS`: считать handshake мёртвым, как только
    /// его стадия исчерпала ретрансмиты (1+2+4 с), не досиживая
    /// `RATCHET_PENDING_TTL` = 30 с.
    ///
    /// **Замер, ради которого ручка появилась** (`lossy_sweep`, 2 узла, 10%
    /// потерь, 60 с, `--jobs 1`): последний ретрансмит стадии уходил на ~7-й
    /// секунде, мёртвой она становилась на ~11-й, а запись жила до 30 с — и в
    /// оставшиеся ~19 с КАЖДЫЙ send к этому пиру получал `AlreadyInFlight`
    /// и молча оставался в очереди. На прогонах, где это случалось дважды,
    /// прогон уходил в полное молчание: `e2e.silent` 60 из 60 при `failed` = 0.
    pub handshake_fail_fast: bool,
    /// `COLD-START-STALL-UNDER-LOSS`: отсрочка сноса после исчерпания стадии.
    /// См. [`DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS`].
    pub handshake_stage_grace_secs: u64,
    /// `SIM-AB-SPLIT-NO-CONFIG-LEVER`: см. [`DEFAULT_PQ_BUNDLE_EAGER_PREKEY`].
    pub pq_bundle_eager_prekey: bool,
}

impl Default for RatchetConfig {
    fn default() -> Self {
        Self {
            handshake_fail_fast: DEFAULT_RATCHET_HANDSHAKE_FAIL_FAST,
            handshake_stage_grace_secs: DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS,
            pq_bundle_eager_prekey: DEFAULT_PQ_BUNDLE_EAGER_PREKEY,
        }
    }
}

/// Чем клиент платит за право залить конверт на propagation-ноду (`PKT-F10b`).
/// Выбор — размен «работа против метаданных», и он осознанный.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum UploadAuth {
    /// Платить PoW (конверт `ver=4`) и остаться для ноды **анонимным**.
    /// Дефолт: незнакомая нода — обычный случай.
    #[default]
    Stamp,
    /// Назваться по `LINKIDENTIFY` и залить без работы (конверт `ver=3`).
    /// Работает, только если нода держит нас в `allow_unstamped_from`.
    /// **Цена — метаданные:** нода узнаёт, что заливал именно этот ключ
    /// (содержимое по-прежнему закрыто, SEC-3).
    Identify,
}

/// `PROP-NO-ADMISSION-NO-THROTTLE`: кого нода вообще пускает заливать/синкать.
///
/// Ортогонально [`PropagationConfig::allow_unstamped_from`]: тот — список
/// ПРИВИЛЕГИЙ (можно без оплаты), а этот — список ДОПУСКА (можно вообще).
/// Повесить допуск на список привилегий значило бы молча сменить смысл
/// настройки у всех, кто её задал.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PropagationAdmission {
    /// Пускать всех (сегодняшнее поведение). Дефолт ⇒ нулевая регрессия и
    /// честная контрфактная рука.
    #[default]
    Open,
    /// Пускать только тех, чей хеш ядра ключей стоит в
    /// [`PropagationConfig::allowed_uploaders`] (приватная нода). Незнакомец
    /// получает отказ по обоим плечам, Link при этом жив.
    AllowList,
}

/// LXMF Propagation Node (Шаг 4.5) + анти-спам `PKT-F10b`.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct PropagationConfig {
    /// Узел работает как propagation-нода (принимает чужой LXMF в очередь
    /// store-and-forward и доставляет получателю при его Announce).
    pub enabled: bool,
    /// **Нода:** требовать оплаченный конверт (`ver=4` + валидный PoW) от
    /// всех, кроме перечисленных в [`Self::allow_unstamped_from`].
    ///
    /// До `PKT-F10b` флаг был надгробием: он обещал LXMF-штамп над plaintext'ом,
    /// которого нода не видит (SEC-3), поэтому `true` валил загрузку конфига
    /// (`PKT-F10`). Теперь работа считается над байтами КОНВЕРТА, нода
    /// проверяет её не расшифровывая — и флаг снова означает ровно то, что
    /// написано. Дефолт `true`: незащищённая очередь заполняется бесплатно.
    pub enforce_stamps: bool,
    /// Стоимость PoW в битах: отправитель перебирает ≈`2^cost` кандидатов,
    /// нода проверяет один хеш. Дефолт [`DEFAULT_STAMP_COST`] = **10** —
    /// осознанное отклонение от reference-минимума LXMF (13 =
    /// `max(0, PROPAGATION_COST(16) - FLEX(3))`, `LXMRouter.py:2121`).
    ///
    /// **Цена замерена, а не оценена** (`stamp_cost_price_measured`, release,
    /// одно ядро десктопа): `10` → **0.33 с**, `13` → 2.65 с, `16` → 22.4 с.
    /// На слабом Android ждать ×5–10 от этих чисел, и платится это на КАЖДУЮ
    /// заливку в офлайн — то есть прямо в UX первого офлайн-сообщения.
    /// **Почему 10, а не 13 (решение автора 2026-07-31):** у LXMF штамп
    /// считает десктопный демон, у нас — телефон в кармане, и 2.65 с ядра
    /// десктопа означают на нём ~15–25 с ожидания на КАЖДОЕ офлайн-сообщение.
    /// Асимметрия «отправитель платит `2^cost`, нода проверяет один хеш» от
    /// понижения не страдает: она множительная, а не аддитивная, и хранилище
    /// ноды защищает вместе со вторым рычагом — потолками очереди.
    ///
    /// **Объявленная узлом цена побеждает эту, а не наоборот.** G6 научил
    /// announce её сообщать: поле `[10..14]` в app-data (раскладка — шапка
    /// `pn_announce.rs`, поле `PnAnnounce::stamp_cost`), клиент несёт его в
    /// `node_stamp_cost` и платит
    /// `node_stamp_cost.unwrap_or(propagation_cfg.stamp_cost)` — греп по этому
    /// выражению в `node.rs` даёт ровно одно попадание. То есть
    /// значение отсюда — **фолбэк** на случай, когда узел о себе не сказал.
    /// Прежняя редакция комментария утверждала обратное («сообщать её в
    /// announce мы не умеем»); она снята, а не вычеркнута молча, потому что
    /// служила посылкой находок. Различитель — собственный тест
    /// `announced_stamp_cost_wins_over_local_config` (`node/tests.rs`, греп по
    /// имени — одно попадание; номер строки здесь не живёт, файл движется):
    /// конверт собирается при `stamp_cost: 8` с объявленной ценой `Some(2)` и
    /// обязан нести штамп, посчитанный на `2`.
    ///
    /// `0` = работа не требуется (сцены симулятора; в проде = выключить
    /// анти-спам, лучше уж `enforce_stamps = false` честно).
    pub stamp_cost: u32,
    /// **Нода:** кому можно заливать без оплаты. Элемент — hex-хеш ЯДРА
    /// ключей загружающего (`SHA-256(X25519_pub ‖ Ed25519_pub)`, 48 симв),
    /// то есть ровно то, что доказывает `LINKIDENTIFY`. Это НЕ адрес
    /// назначения: адрес PQ-привязанной identity считается с ML-DSA-ключом,
    /// которого в LINKIDENTIFY нет (см. `PublicIdentity::hash`).
    pub allow_unstamped_from: Vec<String>,
    /// **Нода:** политика допуска (`PROP-NO-ADMISSION-NO-THROTTLE`). `Open`
    /// (дефолт) — пускать всех; `AllowList` — только
    /// [`Self::allowed_uploaders`] (приватная нода).
    pub admission: PropagationAdmission,
    /// **Нода:** при [`PropagationAdmission::AllowList`] — кому вообще можно
    /// заливать и синкать. Элемент — hex-хеш ЯДРА ключей (48 симв), тот же
    /// формат, что [`Self::allow_unstamped_from`]; отдельный список, потому
    /// что «пущен» и «пущен без оплаты» — разные решения оператора.
    pub allowed_uploaders: Vec<String>,
    /// **Клиент:** чем платим за заливку — работой или именем.
    pub upload_auth: UploadAuth,
    /// **Нода:** потолок очереди в байтах (сумма размеров сообщений).
    /// Переполнение вытесняет самые тяжёлые (`возраст × размер`, порт
    /// `LXMRouter.clean_message_store`). `0` = без потолка (было до
    /// `PKT-F10b`, и это означало «растём до диска»).
    pub max_queue_bytes: i64,
    /// **Нода:** потолок на ОДНОГО получателя. Флуд в один адрес вытесняет
    /// только его собственную очередь, а не чужие. У LXMF такого нет.
    pub max_queue_bytes_per_dest: i64,
    /// **Нода:** `CHANNEL-S3` — потолок архива ОДНОГО канала в байтах постов.
    /// Сверх него вытесняются самые старые посты канала. `0` = без потолка.
    pub archive_bytes_per_channel: i64,
    /// **Нода:** сколько секунд пост канала живёт в архиве; GC на тике
    /// очереди.
    pub archive_ttl_secs: u64,
    /// Hex (48 симв = `ADDRESS_LEN` = 24 байта) destination-hash propagation-ноды, КУДА
    /// клиент пушит LXMF для оффлайн-получателя (Шаг 4.5 Phase 3 client-side).
    /// `None` = клиент не использует propagation (fail как раньше).
    pub node_dest_hex: Option<String>,
    /// `PROP-PEER-SYNC-ABSENT`, слой 1. **Нода:** с какими СОСЕДНИМИ
    /// propagation-нодами оператор разрешает синхронизировать очередь.
    /// Элемент — hex-destination-hash соседней ноды (48 симв = `ADDRESS_LEN`),
    /// тот же формат, что [`Self::node_dest_hex`], а НЕ хеш ядра ключей из
    /// [`Self::allow_unstamped_from`]: сюда мы дозваниваемся, а не сверяем
    /// предъявленное имя.
    ///
    /// # Почему список оператора, а не автопиринг (решение автора 2026-09-03)
    ///
    /// У эталона тут развилка, живущая флагами: `autopeer` /
    /// `autopeer_maxdepth` набирают соседей по announce, `static_peers` /
    /// `from_static_only` держат ровно то, что вписал оператор
    /// (`LXMRouter.py:91-92`). **Взята вторая ветка, и первая не строится даже
    /// под флагом.** Причина — метадата-приватность, а не простота: автопиринг
    /// требует, чтобы узел ПУБЛИЧНО объявлял себя propagation-нодой и принимал
    /// незнакомых соседей, после чего состав сети нод перечисляется любым
    /// наблюдателем, слушающим announce. Для гражданского мессенджера это и
    /// есть та карта, которую собирать не надо.
    ///
    /// Имя `peers`, а не `static_peers`: «static» у эталона противопоставлено
    /// динамически набранным, а у нас другого рода пиров не бывает — приставка
    /// обещала бы несуществующую вторую половину. Греп-якорь на эталонные
    /// имена (`static_peers`, `autopeer`, `from_static_only`, `max_peers`)
    /// живёт в этом абзаце намеренно.
    ///
    /// **Ограничителя `max_peers` нет** и он не нужен: длину списка задаёт
    /// оператор руками, а защищал `max_peers` от автонабора.
    pub peers: Vec<String>,
    /// **Нода:** сколько конвертов доставки узел ведёт ОДНОВРЕМЕННО, когда
    /// получатель вернулся к непустой очереди.
    ///
    /// Считаются обе фазы одного конверта — Link, ждущий `LinkProof`, и
    /// начатый по нему Resource, — потому что фаза-1 сама по себе не потолок:
    /// на быстром канале `LinkProof` возвращается за миллисекунды, слот
    /// освобождается, и следующий announce поставил бы столько же передач
    /// поверх ещё не доехавших.
    ///
    /// `0` = без потолка (поведение до `PROP-DELIVERY-FANOUT-UNCAPPED`:
    /// N конвертов = N одновременных `LinkRequest` в эфир — измерено
    /// `prop_fanout_cap.rs`, M = N при N до 50 включительно).
    pub max_concurrent_deliveries: usize,
    /// `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): после скольких отказов
    /// подряд от ОДНОЙ доказанной личности (в окне [`Self::throttle_secs`])
    /// нода начинает отвечать ей `0xF6` по обоим плечам. `0` = выключено
    /// (дефолт).
    ///
    /// **Честная граница, названная до кода:** троттл по личности обходится
    /// генерацией новой личности (она бесплатна), поэтому это инструмент
    /// оператора против конкретного злоупотребляющего клиента, а НЕ защита от
    /// DoS. Защиту от DoS держат штампы и глобальный бюджет. Дефолт `0`,
    /// потому что «включено по умолчанию» читалось бы как анти-DoS, которым
    /// троттл не является.
    pub throttle_after_rejects: u32,
    /// Окно троттла в секундах: отказы старше окна забываются, и по истечении
    /// окна троттл снимается. Смысл имеет только при
    /// [`Self::throttle_after_rejects`] > 0.
    pub throttle_secs: u64,
}

/// Стоимость PoW по умолчанию. **Не** reference-минимум LXMF (13) — см.
/// [`PropagationConfig::stamp_cost`]: замер 2.65 с против 0.33 с на ядро
/// десктопа, и платит это телефон на каждой офлайн-заливке.
pub const DEFAULT_STAMP_COST: u32 = 10;
/// `OFFLINE-STAMP-COST-FROM-NODE-UNBOUNDED`: потолок цены, которую клиент
/// готов заплатить ЧУЖОМУ узлу.
///
/// Цену объявляет сам узел (G6), клиент брал её без всякого клампа — а
/// `crate::stamp::stamp_valid` при `target_cost > 256` ложен **всегда**, тогда
/// как `generate_envelope_stamp` крутит `loop` без предела итераций. То есть
/// объявленные 257 и выше — не «дорого», а невыполнимо с нулевой
/// вероятностью выхода: поток `spawn_blocking` жжёт ядро навсегда (на телефоне
/// это батарея), а результат ждут `.await`'ом прямо в арме `node_loop`.
///
/// **Значение = 16** — reference-максимум LXMF (`PROPAGATION_COST`) и верхняя
/// точка замеренной шкалы [`PropagationConfig::stamp_cost`]: 22.4 с на ядро
/// десктопа, ×5–10 на слабом Android. Выше этого узел просит не денег, а
/// нашего процессора, и честный ответ — отказ от заливки, а не молчаливая
/// оплата.
pub const MAX_ACCEPTED_STAMP_COST: u32 = 16;
/// Потолок очереди по умолчанию: 64 МиБ.
pub const DEFAULT_MAX_QUEUE_BYTES: i64 = 64 * 1024 * 1024;
/// Потолок на получателя по умолчанию: 4 МиБ.
pub const DEFAULT_MAX_QUEUE_BYTES_PER_DEST: i64 = 4 * 1024 * 1024;
/// Сколько конвертов доставки нода ведёт одновременно по умолчанию — см.
/// [`PropagationConfig::max_concurrent_deliveries`].
///
/// Числа в имени нет намеренно: значение переживёт не всякую сцену, а имя
/// переживает значение.
pub const DEFAULT_MAX_CONCURRENT_DELIVERIES: usize = 4;
/// Окно троттла по умолчанию, секунды. Значимо только когда оператор включил
/// троттл (`throttle_after_rejects` > 0); сам троттл по умолчанию выключен.
pub const DEFAULT_THROTTLE_SECS: u64 = 60;

/// `CHANNEL-S3`: архив канала на ноде по умолчанию — 1 МиБ постов.
pub const DEFAULT_ARCHIVE_BYTES_PER_CHANNEL: i64 = 1024 * 1024;
/// `CHANNEL-S3`: срок поста в архиве по умолчанию — 30 дней, как у очереди.
pub const DEFAULT_ARCHIVE_TTL_SECS: u64 = 30 * 24 * 3600;

impl Default for PropagationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            enforce_stamps: true,
            stamp_cost: DEFAULT_STAMP_COST,
            allow_unstamped_from: Vec::new(),
            admission: PropagationAdmission::default(),
            allowed_uploaders: Vec::new(),
            upload_auth: UploadAuth::default(),
            max_queue_bytes: DEFAULT_MAX_QUEUE_BYTES,
            max_queue_bytes_per_dest: DEFAULT_MAX_QUEUE_BYTES_PER_DEST,
            archive_bytes_per_channel: DEFAULT_ARCHIVE_BYTES_PER_CHANNEL,
            archive_ttl_secs: DEFAULT_ARCHIVE_TTL_SECS,
            node_dest_hex: None,
            peers: Vec::new(),
            max_concurrent_deliveries: DEFAULT_MAX_CONCURRENT_DELIVERIES,
            throttle_after_rejects: 0,
            throttle_secs: DEFAULT_THROTTLE_SECS,
        }
    }
}

impl PropagationConfig {
    /// Распарсить `node_dest_hex` в destination-hash ноды.
    /// `None` если поле не задано / некорректный hex / не та ширина.
    ///
    /// `PROP-NODE-DEST-HEX-TYPO-SILENT`: два отказа из трёх кричат, как у
    /// соседей по этому же `impl` ([`Self::allow_unstamped_hashes`],
    /// [`Self::allowed_uploader_hashes`]). Молчать здесь дороже, чем там:
    /// поле вводит оператор руками (48 hex-символов), а одна опечатка
    /// выключает офлайн-плечо целиком — вызывающий на «не hex», «не та
    /// ширина» и «нода не настроена» получает один и тот же `None`
    /// (`OfflineDecline::NoNode`), и различить их по нему нечем.
    /// «Поле не задано» остаётся тихим: это штатная конфигурация.
    pub fn node_dest(&self) -> Option<[u8; ADDRESS_LEN]> {
        let h = self.node_dest_hex.as_ref()?;
        let bytes = match hex::decode(h) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(entry = %h, error = %e,
                    "propagation.node_dest_hex: не hex — офлайн-плечо выключено");
                return None;
            }
        };
        match <[u8; ADDRESS_LEN]>::try_from(bytes) {
            Ok(arr) => Some(arr),
            Err(b) => {
                tracing::warn!(
                    entry = %h,
                    got = b.len(),
                    want = ADDRESS_LEN,
                    "propagation.node_dest_hex: не та ширина хеша — офлайн-плечо выключено"
                );
                None
            }
        }
    }

    /// Разобранный `allow_unstamped_from`. Нечитаемые элементы отбрасываются
    /// с warn'ом: молча принять «список из нуля адресов» значило бы
    /// требовать оплату с того, кого оператор считал впущенным.
    pub fn allow_unstamped_hashes(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.allow_unstamped_from
            .iter()
            .filter_map(|h| match hex::decode(h) {
                Ok(b) => match <[u8; ADDRESS_LEN]>::try_from(b) {
                    Ok(arr) => Some(arr),
                    Err(b) => {
                        tracing::warn!(
                            entry = %h,
                            got = b.len(),
                            want = ADDRESS_LEN,
                            "propagation.allow_unstamped_from: не та ширина хеша — запись игнорируется"
                        );
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!(entry = %h, error = %e,
                        "propagation.allow_unstamped_from: не hex — запись игнорируется");
                    None
                }
            })
            .collect()
    }

    /// Разобранный `allowed_uploaders` (`PROP-NO-ADMISSION-NO-THROTTLE`).
    /// Копия разбора [`Self::allow_unstamped_hashes`] — тот же формат ядра, но
    /// отдельный список: нечитаемый элемент отбрасывается с warn'ом, потому
    /// что молча сузить/расширить круг допущенных значило бы либо запереть
    /// оператора снаружи собственной ноды, либо впустить лишнего.
    pub fn allowed_uploader_hashes(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.allowed_uploaders
            .iter()
            .filter_map(|h| match hex::decode(h) {
                Ok(b) => match <[u8; ADDRESS_LEN]>::try_from(b) {
                    Ok(arr) => Some(arr),
                    Err(b) => {
                        tracing::warn!(
                            entry = %h,
                            got = b.len(),
                            want = ADDRESS_LEN,
                            "propagation.allowed_uploaders: не та ширина хеша — запись игнорируется"
                        );
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!(entry = %h, error = %e,
                        "propagation.allowed_uploaders: не hex — запись игнорируется");
                    None
                }
            })
            .collect()
    }

    /// Разобранный [`Self::peers`] (`PROP-PEER-SYNC-ABSENT`, слой 1).
    ///
    /// Третья копия того же разбора, что у соседей по `impl`, и по той же
    /// причине отдельная: формат элемента совпадает с
    /// [`Self::node_dest_hex`], а не со списками хешей ядра. Нечитаемый
    /// элемент отбрасывается с warn'ом — молча принять «список из нуля пиров»
    /// значило бы выключить синк целиком там, где оператор его включал, и
    /// отличить это от «пиров не задано» было бы нечем.
    ///
    /// Порядок сохраняется, дубликаты **не** снимаются: и то и другое —
    /// решение уровня таблицы пиров ([`crate::prop_peer::PeerTable`]), которой
    /// известен собственный адрес узла; разбор конфига своего адреса не знает.
    pub fn peer_hashes(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.peers
            .iter()
            .filter_map(|h| match hex::decode(h) {
                Ok(b) => match <[u8; ADDRESS_LEN]>::try_from(b) {
                    Ok(arr) => Some(arr),
                    Err(b) => {
                        tracing::warn!(
                            entry = %h,
                            got = b.len(),
                            want = ADDRESS_LEN,
                            "propagation.peers: не та ширина хеша — запись игнорируется"
                        );
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!(entry = %h, error = %e,
                        "propagation.peers: не hex — запись игнорируется");
                    None
                }
            })
            .collect()
    }
}

/// Per-interface настройки. Сейчас только зарезервированное `mode = "full"`.
/// Полный `MODE_*` (Access Point / Roaming / Boundary / Gateway / Point-to-Point)
/// отложен до Шага 6 — see `docs/rns-diff/transport-routing.md` (`MODE_*`, G10).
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

/// Отказ загрузки `config.toml`.
///
/// Три варианта — не таксономия «на будущее», а три РАЗНЫХ ответа
/// пользователю: среда не отдала файл; в файле опечатка, которую надо
/// поправить буквой; файл написан без единой опечатки и просит того, чего
/// узел не умеет. Прежний `anyhow::Error` эту разницу нёс только текстом,
/// поэтому вызывающая сторона различала случаи либо никак, либо подстрокой.
///
/// Различитель нужен раньше выбора поведения: `min-ffi` сегодня гасит ЛЮБОЙ
/// отказ дефолтом (`NodeApi::load_config_at`), и решить «блокировать запуск
/// или нет» можно только зная, какой это из трёх случаев.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Файл есть, но не прочитался: права, битый носитель, не-UTF-8.
    /// Отвечает среде, а не содержимому конфига.
    #[error("read config {}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// TOML не лёг на схему: опечатка в имени секции или поля, неизвестное
    /// значение enum-поля, не тот тип. Пользователь промахнулся пальцами —
    /// лечится правкой буквы.
    #[error("parse config {}", path.display())]
    Malformed {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    /// Файл разобран целиком, опечаток в нём нет — он просит
    /// функциональности, которой в узле не существует (сегодня: несколько
    /// IFAC-сегментов при node-global IFAC-контексте, см.
    /// [`Config::validate_ifac`]). Правкой буквы не лечится.
    #[error("config {}: {detail}", path.display())]
    Unsupported { path: PathBuf, detail: String },
}

/// Отказ [`Config::resolve_ifac`]: IFAC-контекст в Min один на узел, а
/// сегментов в конфиге названо несколько.
///
/// `IFAC-RESOLVE-CANNOT-EXPRESS-REFUSAL`: прежняя сигнатура `Option` укладывала
/// в `None` два РАЗНЫХ ответа — «IFAC не настроен» и «конфиг неподдержан», —
/// поэтому отказ приходилось держать только на загрузке, а `Config`, собранный
/// в обход неё, молча получал контекст одного из названных сегментов. Замер на
/// сцене `TWO_IFAC_SEGMENTS`: `resolve_ifac` отдавал рабочий контекст,
/// собранный из сегмента `bravo`.
///
/// Тип свой, а не [`ConfigError`]: у того каждый вариант несёт `path`, а
/// `resolve_ifac` пути не знает и знать не должен — он отвечает про
/// СОДЕРЖИМОЕ, кто бы это содержимое ни собрал. Путь дописывает загрузчик
/// ([`Config::validate_ifac`]), и текст отказа у обоих один и тот же.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "IFAC segments: {configured} configured, at most {supported} supported. \
     The node holds a single node-global IFAC context and per-interface IFAC \
     routing does not exist yet, so a config naming several segments has no \
     answer. Segments: {segments}. Leave exactly one."
)]
pub struct IfacUnsupported {
    /// Сколько сегментов с включённым IFAC названо в конфиге.
    pub configured: usize,
    /// Сколько узел умеет (`Config::MAX_IFAC_SEGMENTS`, сегодня 1).
    pub supported: usize,
    /// Перечисление сегментов ПО ИМЕНИ, отсортированное. Passphrase сюда не
    /// попадает: текст уезжает в лог узла.
    pub segments: String,
}

impl Config {
    /// Загрузить конфиг из произвольного пути. Если файла нет — вернуть дефолты.
    ///
    /// Путь приходит снаружи: CLI резолвит XDG (`$XDG_CONFIG_HOME/min/config.toml`),
    /// Android FFI передаёт `Context.getFilesDir()/config.toml`.
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let cfg: Self = toml::from_str(&text).map_err(|source| ConfigError::Malformed {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate_ifac(path)?;
        cfg.validate_numeric(path)?;
        Ok(cfg)
    }

    /// Сколько IFAC-сегментов узел умеет обслуживать одновременно. Ровно один:
    /// IFAC-контекст в Min node-global ([`Config::resolve_ifac`]), per-interface
    /// routing отложен вместе с `MODE_*` (Шаг 6).
    const MAX_IFAC_SEGMENTS: usize = 1;

    /// Границы `announce.rate_cap_percent` — ПРОЦЕНТЫ полосы интерфейса, не
    /// доля. Ноль законен (осознанно молчащий узел), выше сотни смысла нет:
    /// потолок не может быть шире самого канала.
    const ANNOUNCE_RATE_CAP_PERCENT_MIN: f32 = 0.0;
    const ANNOUNCE_RATE_CAP_PERCENT_MAX: f32 = 100.0;

    /// Чем подписывается сегмент без `network_name` (IFAC включён одним
    /// `passphrase`). Само значение passphrase в текст отказа не попадает.
    const UNNAMED_IFAC_SEGMENT: &'static str = "<unset>";

    /// Имена секций `[interface.*]` с включённым IFAC, **отсортированные**.
    ///
    /// Сортировка не косметика: `interface` — это `HashMap`, порядок обхода
    /// которого рандомизирован от процесса к процессу. Замер: 20 запусков
    /// одного бинаря на одном конфиге с двумя сегментами дали 8 раз первый
    /// сегмент и 12 раз второй. Список, собранный в порядке обхода, менял бы
    /// текст отказа при каждом старте, то есть повторял бы ровно тот дефект,
    /// который отказ лечит.
    fn ifac_segment_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .interface
            .iter()
            .filter(|(_, iface)| iface.ifac_enabled())
            .map(|(name, _)| name.as_str())
            .collect();
        names.sort_unstable();
        names
    }

    /// Отказ, а не выбор. Конфиг с двумя и более IFAC-сегментами задаёт вопрос,
    /// на который у узла нет ответа: IFAC-контекст один на узел, а сегментов
    /// названо несколько. Выбрать один — не умолчание, а подбрасывание монеты,
    /// поэтому такой конфиг **неподдержан явно**, пока per-interface IFAC не
    /// сделан.
    ///
    /// Почему не громкий `warn!` с выбором: выбор недетерминирован ОТ
    /// ПЕРЕЗАПУСКА, поэтому лог вчерашнего запуска ничего не говорит о
    /// сегодняшнем. Прибор, показания которого не воспроизводятся, хуже отказа.
    /// Отказ с названием обоих сегментов — единственная форма, одинаково
    /// читаемая при каждом старте.
    fn validate_ifac(&self, path: &Path) -> Result<(), ConfigError> {
        self.resolve_ifac()
            .map(|_| ())
            .map_err(|refusal| ConfigError::Unsupported {
                path: path.to_path_buf(),
                detail: refusal.to_string(),
            })
    }

    /// Байты peering-группы AutoInterface: из конфига либо константа RNS.
    ///
    /// Строка кодируется UTF-8 ровно как у эталона
    /// (`AutoInterface.DEFAULT_GROUP_ID = "reticulum".encode("utf-8")`), поэтому
    /// одинаково написанная группа сходится с python-rns побайтово.
    pub fn auto_iface_group_id(&self) -> Vec<u8> {
        match self.auto_iface.group_id.as_deref() {
            Some(name) => name.as_bytes().to_vec(),
            None => min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec(),
        }
    }

    /// Числовая валидация полей, чей ТИП шире их смысла.
    ///
    /// `rate_cap_percent` — `f32`, то есть в TOML выразимы `-1`, `nan` и
    /// `inf`. Потребитель считает
    /// `cap_bps = (capacity_bps * cap_percent / 100.0) as u64`
    /// ([`crate::announce_rate::AnnounceRateLimiter::can_send`]), а приведение
    /// `f64 → u64` в Rust **насыщающее**: все три значения дают `cap_bps = 0`.
    /// При нулевом потолке `can_send` ложно для любой реальной визитки (187 Б
    /// в окне 60 с = 24 bps), то есть узел перестаёт объявлять себя ВОВСЕ, а
    /// единственный след — счётчик `announce_tx_capped`. Опечатка оператора
    /// обязана выглядеть как отказ, а не как штатная работа, поэтому проверка
    /// стоит на загрузке.
    ///
    /// Почему `Unsupported`, а не `Malformed`: TOML лёг на схему без единой
    /// претензии — файл просит режима, которого у узла нет. Ровно та ветка,
    /// которую [`ConfigError`] и заводили различать.
    ///
    /// Ноль остаётся законным: на нём стоят три e2e-руки `min-node/tests`,
    /// держащие узел молчащим намеренно. Отсекается только невыразимое.
    fn validate_numeric(&self, path: &Path) -> Result<(), ConfigError> {
        let percent = self.announce.rate_cap_percent;
        let legal = Self::ANNOUNCE_RATE_CAP_PERCENT_MIN..=Self::ANNOUNCE_RATE_CAP_PERCENT_MAX;
        if percent.is_finite() && legal.contains(&percent) {
            return Ok(());
        }
        Err(ConfigError::Unsupported {
            path: path.to_path_buf(),
            detail: format!(
                "announce.rate_cap_percent = {percent}: expected a finite value in \
                 {}..={}. The announce budget is computed as \
                 capacity_bps * rate_cap_percent / 100 and cast to u64, which saturates: \
                 a negative, NaN or infinite percent yields a cap of 0 bps and the node \
                 stops announcing itself entirely, with no log line and no failure.",
                Self::ANNOUNCE_RATE_CAP_PERCENT_MIN,
                Self::ANNOUNCE_RATE_CAP_PERCENT_MAX
            ),
        })
    }

    /// Резолвит node-global IFAC-контекст из единственного IFAC-сегмента.
    /// `Ok(None)` ⇒ IFAC выключен (байты на проводе как раньше — backward-compat);
    /// `Err` ⇒ конфиг просит того, чего узел не умеет, и это НЕ то же самое.
    /// Деривация ключа = тот же `derive_ifac_key`, что golden-cross-тестится
    /// byte-exact против python-rns (Slice 1).
    ///
    /// «Единственный» теперь **принуждение, а не ожидание**: [`Config::validate_ifac`]
    /// отвергает файл с двумя и более сегментами прямо в
    /// [`Config::load_or_default`], то есть до появления `Config` на боевом
    /// пути. Прежний докблок обещал «ожидается ≤1» и ничего не проверял, а
    /// `values().find()` брал ПРОИЗВОЛЬНЫЙ сегмент.
    ///
    /// `Config`, собранный в обход загрузчика, теперь накрыт тем же отказом:
    /// [`IfacUnsupported`] отвечает про содержимое, а не про файл, поэтому
    /// проверка одна и живёт в ОДНОМ месте — [`Config::validate_ifac`] её же и
    /// зовёт. Прежнее остаточное плечо («берём первый сегмент по имени»)
    /// снято: молчаливого выбора больше нет ни на одном пути.
    pub fn resolve_ifac(&self) -> Result<Option<IfacContext>, IfacUnsupported> {
        let names = self.ifac_segment_names();
        if names.len() > Self::MAX_IFAC_SEGMENTS {
            let segments = names
                .iter()
                .map(|name| {
                    let network_name = self
                        .interface
                        .get(*name)
                        .and_then(|iface| iface.network_name.as_deref())
                        .unwrap_or(Self::UNNAMED_IFAC_SEGMENT);
                    format!("[interface.{name}] network_name={network_name}")
                })
                .collect::<Vec<_>>()
                .join(", ");
            return Err(IfacUnsupported {
                configured: names.len(),
                supported: Self::MAX_IFAC_SEGMENTS,
                segments,
            });
        }
        let Some(first) = names.first() else {
            return Ok(None);
        };
        let iface = self
            .interface
            .get(*first)
            .expect("имя сегмента взято из этой же карты");
        Ok(Some(IfacContext::new(
            iface.network_name.as_deref(),
            iface.passphrase.as_deref(),
            iface.ifac_size_bytes(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `LINK-PQ-UPGRADE`: v1 and separate budgets by default; an empty list
    /// is "off"; a version the bitmask cannot carry is dropped, not a panic.
    #[test]
    fn link_pq_section_defaults_and_bounds() {
        use min_ratchet::link_upgrade::{VersionSet, LINK_PQ_UPGRADE_V1};
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(
            cfg.link_pq.versions(),
            VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1)
        );
        assert!(cfg.link_pq.separate_peer_budget);

        let off: Config = toml::from_str("[link_pq]\naccepted_versions = []").unwrap();
        assert_eq!(off.link_pq.versions(), VersionSet::EMPTY);

        let odd: Config = toml::from_str(
            "[link_pq]\naccepted_versions = [0, 2, 9]\nseparate_peer_budget = false",
        )
        .unwrap();
        assert_eq!(odd.link_pq.versions(), VersionSet::EMPTY.with(2));
        assert!(!odd.link_pq.separate_peer_budget);
    }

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
        // PKT-F10b: дефолт `true` — незащищённая очередь заполняется бесплатно.
        assert!(cfg.propagation.enforce_stamps);
        assert_eq!(cfg.propagation.stamp_cost, DEFAULT_STAMP_COST);
        assert_eq!(cfg.propagation.upload_auth, UploadAuth::Stamp);
        assert_eq!(cfg.propagation.max_queue_bytes, DEFAULT_MAX_QUEUE_BYTES);
        assert!(cfg.propagation.allow_unstamped_from.is_empty());
        assert!(cfg.propagation.node_dest_hex.is_none());
        assert!(cfg.propagation.node_dest().is_none());
        assert!(cfg.interface.is_empty());
    }

    /// `PKT-F10b` снял надгробие, поставленное `PKT-F10`: тогда `true` валил
    /// загрузку, потому что обещал проверку, которой не существовало. Теперь
    /// проверка есть (PoW над байтами конверта) — и флаг обязан включаться.
    #[test]
    fn enforce_stamps_true_is_accepted_again() {
        let cfg: Config =
            toml::from_str("[propagation]\nenforce_stamps = true\nstamp_cost = 9").unwrap();
        assert!(cfg.propagation.enforce_stamps);
        assert_eq!(cfg.propagation.stamp_cost, 9);

        // `false` остаётся валидным: нода без анти-спама — осознанный выбор
        // оператора, а не забытая настройка.
        let ok: Config = toml::from_str("[propagation]\nenforce_stamps = false").unwrap();
        assert!(!ok.propagation.enforce_stamps);
    }

    /// Клиентская половина: чем платим за заливку. Значение читается строчным
    /// (`serde(rename_all = "lowercase")`), мусор валит загрузку — тихо
    /// откатиться к дефолту значило бы сменить модель приватности молча.
    #[test]
    fn upload_auth_parses_both_arms_and_rejects_garbage() {
        let s: Config = toml::from_str(r#"propagation.upload_auth = "stamp""#).unwrap();
        assert_eq!(s.propagation.upload_auth, UploadAuth::Stamp);
        let i: Config = toml::from_str(r#"propagation.upload_auth = "identify""#).unwrap();
        assert_eq!(i.propagation.upload_auth, UploadAuth::Identify);
        assert!(toml::from_str::<Config>(r#"propagation.upload_auth = "none""#).is_err());
    }

    /// Список впущенных разбирается в хеши ядра ключей; нечитаемая запись
    /// выбрасывается, а не роняет конфиг — но и не превращается в «пустой
    /// список = пускаем всех».
    #[test]
    fn allow_unstamped_from_drops_unreadable_entries() {
        let good = hex::encode([0xAB; ADDRESS_LEN]);
        let cfg: Config = toml::from_str(&format!(
            "propagation.allow_unstamped_from = [\"{good}\", \"zz\", \"0123\"]"
        ))
        .unwrap();
        let parsed = cfg.propagation.allow_unstamped_hashes();
        assert_eq!(parsed, vec![[0xAB; ADDRESS_LEN]]);
    }

    /// `PROP-PEER-SYNC-ABSENT`, слой 1. До лечения `PropagationConfig` стоит
    /// под `deny_unknown_fields`, поэтому список пиров оператора не просто
    /// игнорируется — он валит разбор конфига ЦЕЛИКОМ, то есть узел с таким
    /// конфигом не стартует вовсе.
    #[test]
    fn propagation_peers_list_parses() {
        let a = "ab".repeat(ADDRESS_LEN);
        let b = "cd".repeat(ADDRESS_LEN);
        let parsed =
            toml::from_str::<Config>(&format!("[propagation]\npeers = [\"{a}\", \"{b}\"]\n"));
        assert!(
            parsed.is_ok(),
            "конфиг не принял propagation.peers: {:?}",
            parsed.err()
        );
        let cfg = parsed.unwrap();
        assert_eq!(
            cfg.propagation.peer_hashes(),
            vec![[0xAB; ADDRESS_LEN], [0xCD; ADDRESS_LEN]],
            "порядок списка оператора обязан сохраниться"
        );
    }

    /// Нечитаемая запись выбрасывается поштучно, а не роняет секцию и не
    /// превращает список в пустой: оператор, у которого одна строка с
    /// опечаткой, должен потерять именно её.
    #[test]
    fn propagation_peers_drop_unreadable_entries() {
        let good = hex::encode([0xAB; ADDRESS_LEN]);
        let cfg: Config = toml::from_str(&format!(
            "propagation.peers = [\"{good}\", \"zz\", \"0123\"]"
        ))
        .unwrap();
        assert_eq!(
            cfg.propagation.peers.len(),
            3,
            "сырой список не фильтруется"
        );
        assert_eq!(cfg.propagation.peer_hashes(), vec![[0xAB; ADDRESS_LEN]]);
    }

    /// Дефолт — пустой список: пиринг выключен, пока оператор не назвал соседей
    /// поимённо. Автонабора, который мог бы наполнить список сам, нет.
    #[test]
    fn propagation_peers_default_is_empty() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.propagation.peers.is_empty());
        assert!(cfg.propagation.peer_hashes().is_empty());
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
        // partial: только enabled → enforce_stamps дефолт true (PKT-F10b)
        let p: Config = toml::from_str(r#"propagation.enabled = true"#).unwrap();
        assert!(p.propagation.enabled);
        assert!(p.propagation.enforce_stamps);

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

    /// Кросс-язычный контракт: `config.toml` на Android пишет Kotlin
    /// (`NodeConfig.toml`), читает этот парсер. Здесь заморожен ТОЧНЫЙ текст,
    /// который эмитит writer — иначе смена формата на одной стороне тихо
    /// уводит настройку в дефолт, а увидит это только пользователь на
    /// устройстве. Зеркальный пин — `NodeConfigTest.toml_matches_rust_contract`;
    /// расхождение красит именно его.
    #[test]
    fn android_writer_toml_parses() {
        let relay_only = "[transport]\nmode = \"on\"\n";
        let cfg: Config = toml::from_str(relay_only).unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::On);

        let both = "[propagation]\nnode_dest_hex = \"aabb\"\n\n[transport]\nmode = \"on\"\n";
        let cfg: Config = toml::from_str(both).unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::On);
        assert_eq!(cfg.propagation.node_dest_hex.as_deref(), Some("aabb"));

        // Выключенный релей = отсутствие секции (writer её не пишет), а не
        // `mode = "off"`: пустой файл обязан означать ровно дефолты.
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::Off);
    }

    #[test]
    fn transport_mode_auto_is_alias_for_on() {
        // Отдельного варианта `Auto` больше нет, но старый конфиг обязан
        // продолжать парситься: молчаливый отказ читать файл хуже, чем строка,
        // означающая ровно тот режим, которым она и была на деле.
        let aliased: Config = toml::from_str(r#"transport.mode = "auto""#).unwrap();
        assert_eq!(aliased.transport.mode, TransportMode::On);

        let explicit: Config = toml::from_str(r#"transport.mode = "on""#).unwrap();
        assert_eq!(explicit.transport.mode, TransportMode::On);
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
    fn power_config_default_is_no_battery_and_five_minutes() {
        let cfg = Config::default();
        assert_eq!(cfg.power.platform, crate::power::Platform::NoBattery);
        assert_eq!(cfg.power.stale_after_mins, DEFAULT_POWER_STALE_AFTER_MINS);
    }

    #[test]
    fn power_stale_after_mins_parses() {
        let cfg: Config = toml::from_str(r#"power.stale_after_mins = 10"#).unwrap();
        assert_eq!(cfg.power.stale_after_mins, 10);
        assert_eq!(cfg.power.platform, crate::power::Platform::NoBattery);
    }

    /// `platform` is `#[serde(skip)]` — a `config.toml` cannot claim a
    /// battery source that isn't there. `deny_unknown_fields` rejects the
    /// attempt outright rather than silently ignoring it.
    #[test]
    fn power_platform_is_not_settable_from_toml() {
        let err = toml::from_str::<Config>(r#"power.platform = "has_battery""#).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.to_lowercase().contains("unknown") || msg.contains("platform"),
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
        assert!(matches!(cfg.resolve_ifac(), Ok(None)));
        assert!(matches!(Config::default().resolve_ifac(), Ok(None)));
    }

    #[test]
    fn resolve_ifac_some_when_enabled() {
        // Интерфейс с network_name/passphrase → Some(IfacContext).
        let cfg: Config = toml::from_str(
            "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\nifac_size = 128",
        )
        .unwrap();
        assert!(matches!(cfg.resolve_ifac(), Ok(Some(_))));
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

    /// Строка бэклога `IFAC-SEGMENT-CHOSEN-AT-RANDOM`: конфиг с несколькими
    /// IFAC-сегментами отвергается, а не разрешается монеткой.
    ///
    /// Печать в этих руках — справка об ИСПОЛНЕНИИ (сколько секций рука
    /// действительно увидела), а не отладочный след в библиотеке: «не упало»
    /// приёмкой не считается. Workspace-линт `print_stdout` снят адресно на
    /// этот модуль — тот же приём, что в `stamp.rs`.
    #[allow(clippy::print_stdout)]
    mod ifac_segments {
        use super::*;

        /// Сцена замера: два интерфейса, у обоих IFAC включён. Именно на ней
        /// снят раскол 8/12 по выбранному сегменту за 20 запусков одного
        /// бинаря.
        const TWO_IFAC_SEGMENTS: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"
passphrase = "SECRET-ALPHA"

[interface.eth0]
mode = "full"
network_name = "bravo"
passphrase = "SECRET-BRAVO"
"#;

        /// Записать конфиг во временный файл — `load_or_default` читает путь,
        /// а не строку, и отказ обязан быть проверен на боевом пути загрузки.
        fn write_tmp_config(tag: &str, body: &str) -> std::path::PathBuf {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-config-{tag}-{}-{}.toml",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::write(&p, body).expect("write tmp config");
            p
        }

        /// Два IFAC-сегмента = вопрос, на который у узла нет ответа: IFAC-контекст
        /// node-global, per-interface routing не реализован. До этой правки
        /// `resolve_ifac` брал ПРОИЗВОЛЬНЫЙ сегмент через `HashMap::values().find`
        /// — замер 20 запусков одного бинаря на одном конфиге дал раскол 8/12 по
        /// выбранному сегменту, то есть выбор менялся ОТ ПЕРЕЗАПУСКА и ничего не
        /// писал в лог.
        ///
        /// Проверяется ТЕКСТ отказа, а не факт отказа: сообщение, не называющее
        /// оба сегмента, не даёт оператору убрать лишний.
        #[test]
        fn two_ifac_segments_are_refused_by_name() {
            let path = write_tmp_config("two-ifac", TWO_IFAC_SEGMENTS);
            let text = std::fs::read_to_string(&path).expect("read back");
            let loaded = Config::load_or_default(&path);
            // Убрать файл ДО утверждений: падение руки не должно оставлять
            // мусор в `temp_dir()` (`TEST-TMPDIR-LEFTOVERS`).
            let _ = std::fs::remove_file(&path);

            // Справка об исполнении: рука утверждает, что сцена ДЕЙСТВИТЕЛЬНО
            // содержит два включённых сегмента, то есть ветка `>= 2` достижима,
            // а не «не упало».
            let parsed: Config = toml::from_str(&text).expect("сцена разбирается");
            let sections = parsed.interface.len();
            let enabled = parsed
                .interface
                .values()
                .filter(|i| i.ifac_enabled())
                .count();
            println!("ARM two_ifac sections={sections} ifac_enabled={enabled}");
            assert_eq!(sections, 2, "сцена обязана нести две секции");
            assert_eq!(enabled, 2, "обе секции обязаны иметь включённый IFAC");

            let err = loaded.expect_err("два IFAC-сегмента обязаны быть отвергнуты");
            let msg = format!("{err:#}");
            println!("ARM two_ifac refusal: {msg}");

            for needle in ["wlan0", "eth0", "alpha", "bravo"] {
                assert!(msg.contains(needle), "в отказе нет `{needle}`: {msg}");
            }
            assert!(
                msg.contains(&format!("{enabled} configured")),
                "отказ не называет число сегментов: {msg}"
            );
            // Отказ уезжает в лог узла — passphrase сегмента в нём быть не может.
            for secret in ["SECRET-ALPHA", "SECRET-BRAVO"] {
                assert!(!msg.contains(secret), "passphrase утёк в отказ: {msg}");
            }
        }

        /// Текст отказа обязан читаться ОДИНАКОВО при каждом старте — иначе он
        /// повторяет ровно тот дефект, который лечит. Порядок обхода `HashMap`
        /// рандомизирован, поэтому имена сортируются.
        ///
        /// Мощность названа: при несортированном перечислении шесть сегментов
        /// совпадут с отсортированным порядком с вероятностью 1/6! = 1/720 за
        /// сравнение, то есть страж не декоративен.
        #[test]
        fn refusal_text_is_stable_across_hashmap_orderings() {
            // `if3` намеренно без `network_name` — IFAC включён одним
            // passphrase. Это плечо покрывает `UNNAMED_IFAC_SEGMENT`: сегмент
            // без имени обязан попасть в отказ заглушкой, а не исчезнуть из
            // перечисления (иначе оператор не узнает, что убирать).
            const UNNAMED_INDEX: usize = 3;
            let body: String = (0..6)
                .map(|i| {
                    let ifac = if i == UNNAMED_INDEX {
                        "passphrase = \"only-pass\"".to_string()
                    } else {
                        format!("network_name = \"seg{i}\"")
                    };
                    format!("[interface.if{i}]\nmode = \"full\"\n{ifac}\n\n")
                })
                .collect();

            let mut seen: Vec<String> = Vec::new();
            for _ in 0..64 {
                let cfg: Config = toml::from_str(&body).unwrap();
                assert_eq!(cfg.interface.len(), 6);
                let msg = format!(
                    "{:#}",
                    cfg.validate_ifac(Path::new("scene.toml"))
                        .expect_err("шесть сегментов")
                );
                seen.push(msg);
            }
            println!("ARM stability compared={} distinct={}", seen.len(), {
                let mut u = seen.clone();
                u.sort();
                u.dedup();
                u.len()
            });
            assert_eq!(seen.len(), 64, "рука обязана сравнить 64 сообщения");
            assert!(
                seen.windows(2).all(|w| w[0] == w[1]),
                "текст отказа поехал между разборами: {seen:?}"
            );
            let first = &seen[0];
            assert!(
                first.contains(&format!(
                    "[interface.if{UNNAMED_INDEX}] network_name={}",
                    Config::UNNAMED_IFAC_SEGMENT
                )),
                "сегмент без network_name выпал из отказа: {first}"
            );
            assert!(
                !first.contains("only-pass"),
                "passphrase утёк в отказ: {first}"
            );
            let order: Vec<usize> = (0..6)
                .map(|i| first.find(&format!("if{i}")).expect("сегмент в тексте"))
                .collect();
            assert!(
                order.windows(2).all(|w| w[0] < w[1]),
                "сегменты перечислены не по имени: {first}"
            );
        }

        /// Не-регресс: ОДИН сегмент грузится и резолвится ровно как прежде.
        #[test]
        fn one_ifac_segment_still_loads_and_resolves() {
            let path = write_tmp_config(
                "one-ifac",
                "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\n",
            );
            let loaded = Config::load_or_default(&path);
            let _ = std::fs::remove_file(&path);
            let cfg = loaded.expect("один сегмент грузится");
            let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
            println!(
                "ARM one_ifac sections={} ifac_enabled={enabled}",
                cfg.interface.len()
            );
            assert_eq!(cfg.interface.len(), 1);
            assert_eq!(
                enabled, 1,
                "рука обязана пройти ветку ровно одного сегмента"
            );
            assert!(
                matches!(cfg.resolve_ifac(), Ok(Some(_))),
                "IFAC обязан остаться включённым"
            );
        }

        /// `IFAC-RESOLVE-CANNOT-EXPRESS-REFUSAL`: `Config`, собранный В ОБХОД
        /// `load_or_default` (`toml::from_str` — ровно он), накрыт тем же
        /// отказом, что и файл.
        ///
        /// Замер ДО лечения на этой же сцене: `resolve_ifac` отдавал
        /// `Some(...)` — рабочий IFAC-контекст, собранный из сегмента `bravo`
        /// (`eth0`, первый по СОРТИРОВАННОМУ имени), при двух названных
        /// оператором. Выразить отказ было нечем, поэтому единственный
        /// сторож стоял на загрузке.
        #[test]
        fn bypass_config_with_two_segments_is_refused_too() {
            let cfg: Config = toml::from_str(TWO_IFAC_SEGMENTS).expect("сцена разбирается");
            let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
            println!(
                "ARM bypass sections={} ifac_enabled={enabled}",
                cfg.interface.len()
            );
            assert_eq!(enabled, 2, "сцена обязана нести два включённых сегмента");

            // `expect_err` здесь недоступен: `IfacContext` не `Debug` (и не
            // должен быть — в нём ключевой материал), поэтому разбор явный.
            let refusal = match cfg.resolve_ifac() {
                Ok(_) => panic!("два сегмента обязаны быть отказом, а не выбором"),
                Err(refusal) => refusal,
            };
            let msg = refusal.to_string();
            println!("ARM bypass refusal: {msg}");
            assert_eq!(refusal.configured, 2);
            assert_eq!(refusal.supported, Config::MAX_IFAC_SEGMENTS);
            for needle in ["wlan0", "eth0", "alpha", "bravo"] {
                assert!(msg.contains(needle), "в отказе нет `{needle}`: {msg}");
            }
            for secret in ["SECRET-ALPHA", "SECRET-BRAVO"] {
                assert!(!msg.contains(secret), "passphrase утёк в отказ: {msg}");
            }
        }

        /// Два ответа `resolve_ifac` больше не сливаются: «не настроен» и
        /// «неподдержан» различимы ПО ТИПУ, а не по переспрашиванию конфига.
        #[test]
        fn absent_and_unsupported_are_distinguishable() {
            let absent: Config = toml::from_str("").unwrap();
            let unsupported: Config = toml::from_str(TWO_IFAC_SEGMENTS).unwrap();
            assert!(
                matches!(absent.resolve_ifac(), Ok(None)),
                "IFAC не настроен"
            );
            assert!(unsupported.resolve_ifac().is_err(), "конфиг неподдержан");
        }

        /// Не-регресс: НОЛЬ сегментов — загрузка проходит, `resolve_ifac` = `None`
        /// (IFAC выключен, байты на проводе как раньше).
        #[test]
        fn zero_ifac_segments_load_and_resolve_none() {
            let path = write_tmp_config(
                "zero-ifac",
                "[interface.a]\nmode = \"full\"\n\n[interface.b]\nmode = \"full\"\n",
            );
            let loaded = Config::load_or_default(&path);
            let _ = std::fs::remove_file(&path);
            let cfg = loaded.expect("интерфейсы без IFAC грузятся");
            let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
            println!(
                "ARM zero_ifac sections={} ifac_enabled={enabled}",
                cfg.interface.len()
            );
            assert_eq!(
                cfg.interface.len(),
                2,
                "две секции без IFAC — законный конфиг"
            );
            assert_eq!(enabled, 0, "рука обязана пройти ветку нуля сегментов");
            assert!(matches!(cfg.resolve_ifac(), Ok(None)));
        }
    }

    /// Строка бэклога `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: половина в
    /// `min-transport` была сделана давно (`DiscoveryConfig.group_id`), дыра
    /// была снаружи — поля в конфиге не существовало, замер
    /// `grep -c group_id crates/min-node/src/config.rs` давал **0**.
    #[allow(clippy::print_stdout)]
    mod auto_iface_group {
        use super::*;

        #[test]
        fn group_id_comes_from_config_and_defaults_to_rns_constant() {
            let named: Config = toml::from_str("[auto_iface]\ngroup_id = \"alpha\"\n")
                .expect("секция [auto_iface] обязана разбираться");
            println!("ARM auto_iface named={:?}", named.auto_iface.group_id);
            assert_eq!(named.auto_iface_group_id(), b"alpha".to_vec());

            let bare: Config = toml::from_str("").expect("пустой конфиг");
            assert!(bare.auto_iface.group_id.is_none(), "справка: поле пусто");
            assert_eq!(
                bare.auto_iface_group_id(),
                min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec(),
                "без секции провод обязан остаться прежним"
            );
        }

        /// Смысл строки не в поле, а в том, что группа расходит СЦЕНУ: два
        /// разных значения обязаны дать и разный multicast-адрес, и разный
        /// peering hash. Одинаковый адрес при разной группе означал бы, что
        /// сегментации нет, а поле есть.
        #[test]
        fn different_groups_segment_both_halves() {
            use min_transport::auto_iface::{discovery_config_for, peering_hash};
            let alpha: Config = toml::from_str("[auto_iface]\ngroup_id = \"alpha\"\n").unwrap();
            let bravo: Config = toml::from_str("[auto_iface]\ngroup_id = \"bravo\"\n").unwrap();
            let addr = "fe80::1".parse().expect("link-local");

            let a = discovery_config_for(&alpha.auto_iface_group_id(), "eth0".into(), 2, addr);
            let b = discovery_config_for(&bravo.auto_iface_group_id(), "eth0".into(), 2, addr);
            println!("ARM auto_iface mcast a={} b={}", a.mcast_addr, b.mcast_addr);
            assert_ne!(
                a.mcast_addr, b.mcast_addr,
                "multicast-адрес обязан разойтись"
            );
            assert_ne!(
                peering_hash(&a.group_id, "fe80::1"),
                peering_hash(&b.group_id, "fe80::1"),
                "peering hash обязан разойтись"
            );

            // Контроль: дефолтный конфиг даёт ровно прежний провод.
            let bare: Config = toml::from_str("").unwrap();
            let d = discovery_config_for(&bare.auto_iface_group_id(), "eth0".into(), 2, addr);
            assert_eq!(
                d.group_id,
                min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec()
            );
        }
    }

    /// Строка бэклога `ANNOUNCE-RATE-CAP-ACCEPTS-NEGATIVE-AND-NAN`: опечатка
    /// оператора в числовом поле делает узел ненаходимым, а загрузчик молчит.
    /// Печать — справка об исполнении (какое значение рука действительно
    /// увидела в разобранном конфиге), поэтому `print_stdout` снят адресно.
    #[allow(clippy::print_stdout)]
    mod announce_numeric {
        use super::*;

        fn write_tmp_config(tag: &str, body: &str) -> std::path::PathBuf {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-config-{tag}-{}-{}.toml",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::write(&p, body).expect("write tmp config");
            p
        }

        /// Отказ на загрузке, а не насыщение в рантайме. Проверяется ТЕКСТ:
        /// сообщение, не называющее поле и увиденное значение, не даёт
        /// оператору найти строку в своём `config.toml`.
        #[test]
        fn negative_and_nan_rate_cap_are_refused_by_name() {
            for (tag, body) in [
                ("neg", "announce.rate_cap_percent = -1.0\n"),
                ("nan", "announce.rate_cap_percent = nan\n"),
                ("inf", "announce.rate_cap_percent = inf\n"),
                ("over", "announce.rate_cap_percent = 101.0\n"),
            ] {
                // Справка об исполнении: сцена ДЕЙСТВИТЕЛЬНО несёт негодное
                // значение, то есть проверяемая ветка достижима, а не «не
                // упало на пустом конфиге».
                let parsed: Config = toml::from_str(body).expect("сцена разбирается");
                let seen = parsed.announce.rate_cap_percent;
                println!("ARM rate_cap tag={tag} parsed={seen}");
                assert!(
                    !seen.is_finite() || !(0.0..=100.0).contains(&seen),
                    "сцена {tag} обязана нести негодный процент, а несёт {seen}"
                );

                let path = write_tmp_config(tag, body);
                let loaded = Config::load_or_default(&path);
                let _ = std::fs::remove_file(&path);

                let err = loaded.expect_err("негодный процент обязан быть отвергнут");
                assert!(
                    matches!(err, ConfigError::Unsupported { .. }),
                    "{tag}: ожидался Unsupported, получено {err:?}"
                );
                let msg = format!("{err:#}");
                println!("ARM rate_cap refusal {tag}: {msg}");
                assert!(
                    msg.contains("announce.rate_cap_percent"),
                    "{tag}: отказ обязан назвать поле — {msg}"
                );
            }
        }

        /// Положительный контроль: законные значения по-прежнему грузятся.
        /// Ноль — выразимое намерение «молчать» (на нём стоят три e2e-руки
        /// `min-node/tests`), а не промах пальцами, и отвергать его нельзя.
        #[test]
        fn legal_rate_cap_values_still_load() {
            for (tag, body, want) in [
                ("zero", "announce.rate_cap_percent = 0.0\n", 0.0f32),
                ("two", "announce.rate_cap_percent = 2.0\n", 2.0),
                ("full", "announce.rate_cap_percent = 100.0\n", 100.0),
            ] {
                let path = write_tmp_config(tag, body);
                let loaded = Config::load_or_default(&path);
                let _ = std::fs::remove_file(&path);
                let cfg = loaded.unwrap_or_else(|e| panic!("{tag} обязан грузиться: {e:#}"));
                println!(
                    "ARM rate_cap ok tag={tag} value={}",
                    cfg.announce.rate_cap_percent
                );
                assert!((cfg.announce.rate_cap_percent - want).abs() < 1e-6);
            }
        }
    }
}
