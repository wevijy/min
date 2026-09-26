// SPDX-License-Identifier: Apache-2.0
//! Propagation node ingestion (Шаг 4.5 Phase 2a).
//!
//! Pure-логика приёма пачки LXMF от клиента в propagation-очередь. Wiring в
//! `node_loop` (Link-data путь под node-mode) + `NodeCommand::Propagation*` —
//! Phase 2b. Reusable harness `node_loop_stress.rs` (DEBT-4) покроет
//! propagation-cmd-during-resolve в Phase 2b.
//!
//! **Анти-спам (`PKT-F10b`) стоит здесь и работает по байтам конверта.**
//! Живой прод-вход ровно один: [`ingest_propagation_envelope`], и конверт для
//! ноды непрозрачен. LXMF-штамп (`validate_pn_stamp`) считается над plaintext'ом,
//! которого у ноды нет по построению (SEC-3), — поэтому проверяется НЕ он, а
//! envelope-штамп: PoW над `SHA-256(конверт без хвостовых 32 байт)`. Нода
//! считает его, ничего не расшифровывая; privacy-инвариант цел.
//!
//! Что защищает и что нет, честно: штамп бережёт **хранилище ноды**, а не
//! эфир — флуд занимает радио до всякой проверки. Эфир не защищает ничто из
//! здешнего; хранилище защищают ДВА рычага, и оба нужны:
//! потолки очереди (вытеснение, [`min_store::Store::propagation_evict_to_fit`])
//! и стоимость входа для незнакомца.
//!
//! Дедуп по первым 16 байтам `SHA-256(envelope)`.

// Используется только в тестах этого файла (несколько test-модулей).
#[cfg(test)]
use min_identity::ADDRESS_LEN;
use min_store::Store;

/// `PKT-F10b-UPLOAD-REJECT-SILENT` + `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`:
/// context Link-пакета, которым нода **называет клиенту исход заливки**.
///
/// Изначально канал был односторонним — только отказ, — и успех сигнализировался
/// молчанием. Пока клиент книжил `Delivered` по транспортному Resource-proof'у,
/// это было незаметно; как только книжка перестаёт врать, молчание становится
/// неотличимо от `IngestOutcome::NodeFault`, и заливку нечем завершить: строка
/// висела бы `in_flight` до TTL, а потом читалась бы «не доставлено» на
/// успешном пути. Поэтому канал симметричен: у исхода есть оба знака.
///
/// **Почему отдельный пакет, а не RESPONSE.** У заливки нет REQUEST'а: конверт
/// приезжает сырым link-data либо Resource'ом, `request_id` взять неоткуда, и
/// механизм `/get` ([`crate::propagation_sync::SyncResponse`]) здесь
/// неприменим целиком — не «не хватает варианта в енуме», а нет канала.
/// LXMF решает это ровно так же — **отдельным пакетом поверх того же Link'а**:
/// `reject_data = msgpack.packb([LXMPeer.ERROR_INVALID_STAMP]);
/// RNS.Packet(packet.link, reject_data).send()` (`LXMRouter.py:2136-2138`), а
/// клиент разбирает его отдельным callback'ом
/// `propagation_transfer_signalling_packet` (`LXMRouter.py:2498-2511`).
/// Единственное расхождение с референсом — тело: у нас два байта вместо
/// msgpack-списка, потому что msgpack на wire мы не носим нигде, кроме
/// REQUEST/RESPONSE.
///
/// Байт `0x12` — следующий свободный Min-extension рядом с
/// `min_packet::CONTEXT_RATCHET` (`0x10`) и `CONTEXT_PQ_BUNDLE_REQ` (`0x11`):
/// вне Resource `0x01–0x07`, REQUEST/RESPONSE `0x09/0x0A`, Channel `0x0E`,
/// RNS `0xFA–0xFE`. Демукс идёт по КОНТЕКСТУ, а не по первому байту тела —
/// иначе повторился бы `BUG-ENVELOPE-PREFIX-COLLISION`.
///
/// Константа живёт здесь, а не в `min-packet`, вместе с кодеком тела: она
/// не часть Reticulum-формата, а часть propagation-протокола (как
/// `PROP_SYNC_V1` у `/get`). Уникальность байта держит тест
/// `verdict_context_collides_with_nothing_the_link_dispatch_knows`.
pub const PROPAGATION_VERDICT_CONTEXT: u8 = 0x12;

/// Версия тела verdict-пакета — тот же приём, что у `/get`
/// (`propagation_sync::PROP_SYNC_V1`): один байт впереди, чтобы
/// вторая версия формата отличалась от первой не по длине.
const PROP_VERDICT_V1: u8 = 0x01;

/// Длина тела verdict-пакета: версия + код.
const PROP_VERDICT_LEN: usize = 2;

/// Код «конверт принят на хранение».
///
/// **Почему не из диапазона LXMF.** `LXMPeer.py:24-30` — таблица ОШИБОК
/// (`0xF4`/`0xF5`/`0xF6`), и свободного «всё хорошо» в ней нет: у LXMF успех
/// заливки тоже молчалив. В частности `0xF6` теперь занят под
/// `ERROR_THROTTLED` ([`UploadReject::Throttled`]), и переиспользовать его под
/// противоположный по знаку смысл нельзя. Поэтому код успеха взят из НАШЕГО
/// диапазона, ниже всей таблицы ошибок.
///
/// **Совместимость держится сама.** Старый клиент разбирает тело
/// `decode_upload_reject`-ом, не знает кода `0x01` и **молча игнорирует**
/// (ветка `None` — «выдумать за отправителя причину нельзя»), то есть
/// откатывается ровно к сегодняшнему поведению. Отдельного согласования
/// версий не нужно: версия тела не менялась, длина не менялась.
const PROP_VERDICT_ACCEPTED: u8 = 0x01;

/// `PKT-F10b-UPLOAD-REJECT-SILENT`: за что нода отвергла заливку.
///
/// Числа — те же, что у LXMF (`LXMPeer.py:24-30`), по той же причине, что и у
/// [`crate::propagation_sync::SyncStatus`]: при расхождении реализаций один и
/// тот же отказ читался бы двумя разными кодами, а сверять их было бы не с чем.
/// Портированы `ERROR_INVALID_DATA`, `ERROR_INVALID_STAMP` и — с приходом
/// [`PropagationThrottle`] — `ERROR_THROTTLED` (`0xF6`,
/// `LXMRouter.py:60,2280-2286`): раньше кода не было, потому что не было
/// механизма; `PROP-NO-ADMISSION-NO-THROTTLE` его завёл.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadReject {
    /// Байты не разобрались как конверт. `LXMPeer.ERROR_INVALID_DATA`.
    InvalidData,
    /// Конверт без валидного envelope-штампа, а оператор работу требует.
    /// `LXMPeer.ERROR_INVALID_STAMP` — тот самый код, которым LXMF отвергает
    /// неоплаченную заливку (`LXMRouter.py:2137`).
    InvalidStamp,
    /// `PROP-EVICT-AFTER-ACCEPT-SILENT`: конверт не пережил вытеснение по
    /// потолку очереди — он же и оказался самым тяжёлым.
    ///
    /// **Кода из LXMF тут нет и быть не может:** у референса «не влез» не
    /// сигнализируется вовсе (`clean_message_store` чистит молча), поэтому
    /// байт взят из НАШЕГО диапазона, рядом с [`UploadVerdict::Accepted`]
    /// (`0x01`) и ниже всей таблицы ошибок LXMF.
    QueueFull,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: приватная нода (`AllowList`) не пускает
    /// этого загружающего вовсе. **Не** `InvalidStamp`: платить незачем, его
    /// не примут ни за какую работу; и **не** `Throttled`: «сюда не пускают» ≠
    /// «слишком частишь». Код из НАШЕГО диапазона (у LXMF допуска нет).
    NotAdmitted,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: слишком много отказов подряд от этой
    /// личности ([`PropagationThrottle`]). `LXMPeer.ERROR_THROTTLED` (`0xF6`).
    /// **Не** `NotAdmitted`: допущен, но частит; лечится ожиданием, не списком.
    Throttled,
}

impl UploadReject {
    pub fn to_byte(self) -> u8 {
        match self {
            UploadReject::QueueFull => 0x02,
            UploadReject::NotAdmitted => 0x03,
            UploadReject::InvalidData => 0xF4,
            UploadReject::InvalidStamp => 0xF5,
            UploadReject::Throttled => 0xF6,
        }
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x02 => Some(UploadReject::QueueFull),
            0x03 => Some(UploadReject::NotAdmitted),
            0xF4 => Some(UploadReject::InvalidData),
            0xF5 => Some(UploadReject::InvalidStamp),
            0xF6 => Some(UploadReject::Throttled),
            _ => None,
        }
    }

    /// Причина в том виде, в каком её увидит пользователь
    /// (`SendStatus::Failed { reason }` → FFI → UI). Строки — контракт с
    /// Kotlin ровно в той же мере, что и у `PropagationSyncStatus`: менять их
    /// нельзя, не поправив UI. Ради этого различения задача и существует —
    /// «не оплачено» обязано читаться иначе, чем «не долетело».
    pub fn reason(self) -> &'static str {
        match self {
            UploadReject::InvalidData => "propagation node rejected the upload: malformed envelope",
            UploadReject::InvalidStamp => {
                "propagation node rejected the upload: envelope stamp not paid"
            }
            UploadReject::QueueFull => "propagation node dropped the upload: its queue is full",
            UploadReject::NotAdmitted => {
                "propagation node rejected the upload: this node does not admit you"
            }
            UploadReject::Throttled => {
                "propagation node throttled the upload: too many rejects, try later"
            }
        }
    }
}

/// Исход заливки в том виде, в каком нода сообщает его клиенту.
///
/// Два знака, а не один: пока знак был только отрицательный, «принято» и
/// «нода уронила вставку» (`IngestOutcome::NodeFault`) приезжали клиенту
/// одинаковым молчанием.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadVerdict {
    /// Конверт принят на хранение. Соответствует `IngestOutcome::Stored` и
    /// `IngestOutcome::Duplicate` — для заливающего это один и тот же исход.
    ///
    /// ⚠️ «Принят на хранение» ≠ «доставлен адресату», и подменять одно другим
    /// нельзя: адресат заберёт конверт своим синком, а нода узнает об этом
    /// delete-on-proof'ом, до заливающего же этот факт не доезжает вовсе.
    Accepted,
    /// Отказ с названной причиной.
    Rejected(UploadReject),
}

impl UploadVerdict {
    pub fn to_byte(self) -> u8 {
        match self {
            UploadVerdict::Accepted => PROP_VERDICT_ACCEPTED,
            UploadVerdict::Rejected(r) => r.to_byte(),
        }
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        if b == PROP_VERDICT_ACCEPTED {
            return Some(UploadVerdict::Accepted);
        }
        UploadReject::from_byte(b).map(UploadVerdict::Rejected)
    }
}

/// Тело verdict-пакета: `[версия, код]`.
pub fn encode_upload_verdict(verdict: UploadVerdict) -> [u8; PROP_VERDICT_LEN] {
    [PROP_VERDICT_V1, verdict.to_byte()]
}

/// Разобрать тело verdict-пакета. `None` — чужая версия либо незнакомый код:
/// молчаливо игнорируем, потому что выдумать за отправителя исход нельзя.
pub fn decode_upload_verdict(buf: &[u8]) -> Option<UploadVerdict> {
    if buf.len() != PROP_VERDICT_LEN || buf[0] != PROP_VERDICT_V1 {
        return None;
    }
    UploadVerdict::from_byte(buf[1])
}

/// Собрать verdict-пакет поверх живого Link'а (зеркало
/// `crate::link_state::build_response_packet`, но со своим context'ом и
/// телом). Живёт рядом с кодеком, а не в `link_state`, по той же причине, что
/// и [`PROPAGATION_VERDICT_CONTEXT`].
///
/// `dir` — `tx_dir` ОТПРАВИТЕЛЯ: вердикт выносит нода, то есть в живой сцене
/// responder, но роль остаётся параметром — Link к ноде поднимает клиент, и
/// закладываться на это здесь нечем.
pub fn build_upload_verdict_packet(
    link_id: [u8; min_packet::LINK_ID_LEN],
    derived_key: &[u8; 64],
    dir: u8,
    verdict: UploadVerdict,
) -> min_packet::DataPacket {
    let plain = encode_upload_verdict(verdict);
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &plain);
    min_packet::DataPacket::new_for_link(link_id, cipher, PROPAGATION_VERDICT_CONTEXT)
}

/// Исход приёма одного конверта на ноде.
///
/// Раньше здесь был `bool`, и он схлопывал ТРИ разных исхода в одно значение:
/// новый конверт (`true`), дубликат и отказ (оба `false`). Пока значение уходило
/// в `tracing`, разница ничего не стоила; как только по нему надо отвечать
/// клиенту, она становится решающей — послать отказ на дубликат значит
/// отвергнуть заливку, которая на самом деле уже принята.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    /// Конверт лёг в очередь.
    ///
    /// ⚠️ «Лёг» ≠ «лежит»: следом отрабатывают потолки очереди, и вытеснение
    /// считает вес `max(возраст_в_четвертях_недели, 1) × размер`
    /// (`min-store::propagation::evict_heaviest`). У свежей строки возраст
    /// зажат единицей, поэтому крупный конверт может перевесить старую мелочь
    /// и быть удалён тем же вызовом, что его принял. Отказом это не считается
    /// и клиенту не сообщается — кода «не влез» в `LXMPeer.py:24-30` нет, а
    /// выдумывать его в рамках этой правки не за что. Названный carry:
    /// вытеснение сразу после приёма — тихая потеря, и лечится она вместе с
    /// **G4** (лимиты передачи), а не здесь.
    Stored,
    /// Конверт уже лежал (captured-replay либо честный повтор клиента).
    /// **Не отказ:** для заливающего исход тот же, что `Stored`.
    Duplicate,
    /// Отказ с названной причиной — она едет клиенту reject-пакетом.
    Rejected(UploadReject),
    /// Сбой на стороне ноды (запись в очередь не удалась). Кода для этого в
    /// `LXMPeer.py:24-30` нет, и выдумывать его в рамках этой правки не за что:
    /// названный отказ терминален (повтор той же заливки отвергнут так же), а
    /// сбой хранилища — нет, его правильный исход именно повтор.
    ///
    /// ⚠️ **Но тишина здесь сегодня читается не как «повтори».** На живом
    /// Resource-пути клиент уже получил транспортный Resource-proof ноды и по
    /// нему пометил строку доставленной (`node.rs`, арм `r.delivered` →
    /// `outbox_mark_delivered`). Значит при упавшей вставке отправитель видит
    /// «доставлено» и не повторит никогда. Названный carry: пока заливка
    /// книжится `Delivered` по транспортному proof'у, ЛЮБОЕ молчание ноды
    /// читается как успех, и никакой код отказа этого не лечит — лечится это
    /// там, где книжится `Delivered`.
    NodeFault,
}

impl IngestOutcome {
    /// Принят ли конверт (новый или дубль) — то, что раньше значило `true`.
    pub fn accepted(self) -> bool {
        matches!(self, IngestOutcome::Stored | IngestOutcome::Duplicate)
    }

    /// Что сказать заливающему. `None` — сказать нечего, и это НЕ «всё
    /// хорошо»: единственный такой исход — [`IngestOutcome::NodeFault`], у
    /// которого правильная реакция клиента — повтор, а не терминальный статус.
    /// Молчание работает как «повтори» ровно с тех пор, как приём перестал
    /// книжиться по транспортному proof'у
    /// (`PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`); до этого оно читалось
    /// успехом, и потому кода для сбоя не заводили.
    pub fn verdict(self) -> Option<UploadVerdict> {
        match self {
            IngestOutcome::Stored | IngestOutcome::Duplicate => Some(UploadVerdict::Accepted),
            IngestOutcome::Rejected(r) => Some(UploadVerdict::Rejected(r)),
            IngestOutcome::NodeFault => None,
        }
    }

    pub fn reject(self) -> Option<UploadReject> {
        match self {
            IngestOutcome::Rejected(r) => Some(r),
            _ => None,
        }
    }
}

/// Политика приёма на propagation-ноде (`PKT-F10b`). Собирается из
/// `config.propagation` + того, что известно про КОНКРЕТНОГО загружающего.
#[derive(Debug, Clone, Copy)]
pub struct IngestPolicy {
    /// Требовать оплаченный конверт со всех, кроме впущенных оператором.
    pub enforce_stamps: bool,
    /// Стоимость PoW в битах (`config.propagation.stamp_cost`).
    pub stamp_cost: u32,
    /// Загружающий назвался по `LINKIDENTIFY` И стоит в
    /// `allow_unstamped_from` ⇒ работу с него не требуем. Считает вызывающий:
    /// у этого модуля нет ни Link'а, ни реестра сессий.
    pub uploader_allowed_unstamped: bool,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: загружающий вообще допущен на ноду.
    /// При [`crate::config::PropagationAdmission::Open`] — всегда `true`; при
    /// `AllowList` — только если хеш ядра стоит в `allowed_uploaders`.
    /// Проверяется РАНЬШЕ оплаты: «сюда не пускают» ≠ «не оплачено».
    pub admitted: bool,
    /// Потолок очереди в байтах; `0` = выключен.
    pub max_queue_bytes: i64,
    /// Потолок на одного получателя; `0` = выключен.
    pub max_queue_bytes_per_dest: i64,
}

impl IngestPolicy {
    /// Политика для пути, где загружающий заведомо неизвестен (одиночный
    /// пакет: Link'а нет ⇒ и `LINKIDENTIFY` быть не могло).
    pub fn anonymous(cfg: &crate::config::PropagationConfig) -> Self {
        Self {
            enforce_stamps: cfg.enforce_stamps,
            stamp_cost: cfg.stamp_cost,
            uploader_allowed_unstamped: false,
            // Путь без Link'а не может доказать личность, поэтому при
            // `AllowList` он не допущен: приватная нода анонимных не пускает.
            admitted: cfg.admission == crate::config::PropagationAdmission::Open,
            max_queue_bytes: cfg.max_queue_bytes,
            max_queue_bytes_per_dest: cfg.max_queue_bytes_per_dest,
        }
    }

    /// Та же политика, но загружающий доказал ключ и впущен оператором.
    pub fn with_allowed_uploader(mut self, allowed: bool) -> Self {
        self.uploader_allowed_unstamped = allowed;
        self
    }

    /// Та же политика с явным вердиктом допуска.
    pub fn with_admitted(mut self, admitted: bool) -> Self {
        self.admitted = admitted;
        self
    }
}

/// Конфиг ноды + разобранный allow-список в одном месте: чтобы «кто впущен»
/// решалось ОДНОЙ функцией, а не тремя похожими на трёх путях приёма.
#[derive(Debug, Clone)]
pub struct PropagationGate {
    base: IngestPolicy,
    allow_unstamped: Vec<[u8; min_identity::ADDRESS_LEN]>,
    admission: crate::config::PropagationAdmission,
    allowed_uploaders: Vec<[u8; min_identity::ADDRESS_LEN]>,
    stamp_work: std::sync::Arc<std::sync::Mutex<StampWorkBudget>>,
}

impl PropagationGate {
    pub fn from_config(cfg: &crate::config::PropagationConfig) -> Self {
        Self {
            base: IngestPolicy::anonymous(cfg),
            allow_unstamped: cfg.allow_unstamped_hashes(),
            admission: cfg.admission,
            allowed_uploaders: cfg.allowed_uploader_hashes(),
            stamp_work: std::sync::Arc::new(std::sync::Mutex::new(StampWorkBudget::default())),
        }
    }

    /// Ведро проверок штампа этой ноды
    /// ([`StampWorkBudget`], `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`).
    ///
    /// Живёт в гейте, а не отдельным аргументом трёх путей приёма, по той же
    /// причине, по которой в гейте живёт допуск: рычаг один на ноду, и три
    /// его копии разошлись бы. Клон гейта разделяет то же ведро — ядро у ноды
    /// одно, сколько бы копий политики ни собрали.
    ///
    /// Отравленный замок читается через `into_inner`: ведро — счётчик, а не
    /// инвариант, и падать из-за чужой паники ему не за что.
    pub fn stamp_work(&self) -> std::sync::MutexGuard<'_, StampWorkBudget> {
        self.stamp_work
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Пущен ли доказанный ключ. `Open` — всегда; `AllowList` — только из
    /// списка. Общая половина обоих плеч (заливка и синк).
    fn admits(&self, core_hash: Option<[u8; min_identity::ADDRESS_LEN]>) -> bool {
        match self.admission {
            crate::config::PropagationAdmission::Open => true,
            crate::config::PropagationAdmission::AllowList => {
                core_hash.is_some_and(|h| self.allowed_uploaders.contains(&h))
            }
        }
    }

    /// `PROP-NO-ADMISSION-NO-THROTTLE`: пущен ли на синк тот, кто доказал
    /// `verified_identity`. Синк-плечо зовёт это до проверки владения адресом.
    pub fn admits_sync(&self, verified_identity: Option<[u8; 64]>) -> bool {
        self.admits(core_hash_of(verified_identity))
    }

    /// Путь без Link'а: загружающий неизвестен, значит платит (и при
    /// `AllowList` — не допущен, см. [`IngestPolicy::anonymous`]).
    pub fn anonymous(&self) -> IngestPolicy {
        self.base
    }

    /// Загружающий доказал ключ по `LINKIDENTIFY` (`LinkSession::
    /// verified_identity`, 64 байта `X25519_pub ‖ Ed25519_pub`).
    ///
    /// Сверяем хеш ЯДРА ключей, а не адрес: ML-DSA-ключа в `LINKIDENTIFY` нет,
    /// и адрес PQ-привязанной identity из этих 64 байт не выводится
    /// (`PublicIdentity::hash` считает его с ML-DSA). Хеш ядра однозначен
    /// ровно настолько, насколько однозначно доказанное — сам ключ.
    pub fn for_uploader(&self, verified_identity: Option<[u8; 64]>) -> IngestPolicy {
        self.for_link_uploader(verified_identity, false).0
    }

    /// [`Self::for_uploader`] with rule E of `LINK-PQ-UPGRADE` (§5.4):
    /// `classic_peer_core` — the core was bound by a classical `LINKIDENTIFY`
    /// and is a configured peer's core. Then `allow_unstamped` does not apply:
    /// a quantum attacker would otherwise pass for the peer. Admission is
    /// untouched, so the peer's own classical uploads still go in, with a
    /// stamp. The flag says whether the exception was withheld, which is the
    /// one reason of `link_identify_peer_core_classic`.
    pub fn for_link_uploader(
        &self,
        verified_identity: Option<[u8; 64]>,
        classic_peer_core: bool,
    ) -> (IngestPolicy, bool) {
        let core = core_hash_of(verified_identity);
        let listed = core.is_some_and(|h| self.allow_unstamped.contains(&h));
        let withheld = listed && classic_peer_core;
        let policy = self
            .base
            .with_allowed_uploader(listed && !withheld)
            .with_admitted(self.admits(core));
        (policy, withheld)
    }
}

/// Хеш ЯДРА ключей из 64 байт `LINKIDENTIFY` (`X25519_pub ‖ Ed25519_pub`).
/// `None` — личность не доказана или байты не разобрались. Общий для допуска
/// и для allow-списка: оба сверяют один и тот же хеш ядра, а не адрес (в
/// `LINKIDENTIFY` нет ML-DSA-ключа, из которого считается адрес).
fn core_hash_of(verified_identity: Option<[u8; 64]>) -> Option<[u8; min_identity::ADDRESS_LEN]> {
    verified_identity
        .and_then(|pk| min_identity::PublicIdentity::from_bytes(&pk).ok())
        .map(|id| id.hash())
}

/// Доля ОДНОГО ядра, которую нода готова отдать проверке чужой, ещё не
/// подтверждённой работы. Знаменатель, а не проценты: величина смысловая —
/// «одна шестнадцатая ядра», и в этом виде она читается на любой машине.
const STAMP_WORK_CPU_SHARE_DENOM: f64 = 16.0;

/// Номинальная цена одной проверки envelope-штампа, мс — **замер, не оценка**.
///
/// `tests/envelope_stamp_cost_asymmetry.rs` (release, N=200, конверт 90 Б):
/// p50 = **1.20 мс** на машине этой правки, **3.02 мс** на машине, снявшей
/// строку. Берётся БОЛЬШЕЕ из двух: заниженный номинал даёт завышенную
/// ставку, то есть ошибку в сторону атакующего.
const STAMP_CHECK_NOMINAL_MS: f64 = 3.0;

/// `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: ставка ведра — сколько
/// проверок штампа нода готова посчитать в секунду. `1000 мс / доля ядра /
/// цена одной проверки` ≈ 20.8 шт/с.
pub const STAMP_WORK_CHECKS_PER_SEC: f64 =
    1000.0 / STAMP_WORK_CPU_SHARE_DENOM / STAMP_CHECK_NOMINAL_MS;

/// Ёмкость ведра, в секундах ставки (≈62 проверки). Якорь — пачка заливок
/// после реконнекта: клиент, простоявший офлайн, заливает накопленное
/// всплеском, и ставка без burst'а растянула бы его на минуты.
pub const STAMP_WORK_BURST_SECS: f64 = 3.0;

/// `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: token bucket на **число
/// проверок envelope-штампа**, а не на байты.
///
/// # Что именно лечится
///
/// Проверка штампа считает 256 000-байтный workblock **до** того, как станет
/// известно, платил ли отправитель ([`crate::stamp::validate_envelope_stamp`]),
/// и стоимость не зависит от размера конверта — тело сворачивается в 32 байта.
/// Значит 90 байт мусора от анонима стоят ноде целую проверку: асимметрия
/// PoW, ради которой штамп и заводился, против НЕПЛАТИВШЕГО развёрнута.
/// Замер: 160 конвертов мусора — 160 workblock'ов, 183 мс ядра
/// (`tests/envelope_stamp_work_budget.rs`).
///
/// Дешёвого полного лечения нет и быть не может: пока вердикт выносится
/// после работы, цену ОДНОЙ проверки не срезать. Ограничить можно только
/// **частоту**, и ведро ограничивает её так, что поток любой длины покупает
/// не больше всплеска.
///
/// # Почему ведро, а не ключ по источнику
///
/// Ключ по адресу источника дешевле, но деградирует под ротацией — граница,
/// уже поданная `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`: на
/// `auto_iface` адрес выбирает атакующий. Ведро глобальное именно потому,
/// что защищает ресурс, которого у ноды один — ядро.
///
/// # Цена лечения, названная честно
///
/// Под потоком честная анонимная заливка получает `0xF6`
/// ([`UploadReject::Throttled`], «частишь, попробуй позже») вместо приёма.
/// Это отказ, а не потеря: код терминальным не является, повтор законен.
/// Впущенный оператором загружающий (`allow_unstamped_from`) не платит вовсе
/// и ведра не касается — `must_pay` для него `false`.
///
/// `per_sec == 0.0` — ставка снята ([`Self::unlimited`]): контрфактная рука
/// замера и аварийный тумблер, тем же приёмом, что у
/// [`crate::resource_budget::GlobalRxBudget`].
#[derive(Debug, Clone, Copy)]
pub struct StampWorkBudget {
    tokens: f64,
    per_sec: f64,
    cap: f64,
    /// `None` — ведро ещё не видело часов: первая заливка задаёт отсчёт.
    last_ms: Option<i64>,
    refused: u64,
}

impl Default for StampWorkBudget {
    fn default() -> Self {
        Self::new(STAMP_WORK_CHECKS_PER_SEC, STAMP_WORK_BURST_SECS)
    }
}

impl StampWorkBudget {
    /// Ведро со ставкой `per_sec` проверок/с и ёмкостью `burst_secs` секунд
    /// этой ставки. Стартует полным — узел загружается готовым впитать пачку.
    pub fn new(per_sec: f64, burst_secs: f64) -> Self {
        let cap = per_sec * burst_secs;
        Self {
            tokens: cap,
            per_sec,
            cap,
            last_ms: None,
            refused: 0,
        }
    }

    /// Ведро снято: проверка штампа считается всегда.
    pub fn unlimited() -> Self {
        Self::new(0.0, 0.0)
    }

    pub fn is_unlimited(&self) -> bool {
        self.per_sec == 0.0
    }

    /// Взять право посчитать ОДИН workblock. `false` ⇒ права нет, и вызывающий
    /// обязан отказать ДО работы, иначе ведро бессмысленно.
    ///
    /// Часы здесь — `unix_ms` вызывающего, то есть НЕ монотонные: шаг назад
    /// пополнения не даёт (`max(0)`), а не отматывает ведро.
    pub fn try_spend(&mut self, now_ms: i64) -> bool {
        if self.is_unlimited() {
            return true;
        }
        let last = *self.last_ms.get_or_insert(now_ms);
        let elapsed_secs = (now_ms - last).max(0) as f64 / 1000.0;
        self.last_ms = Some(now_ms);
        self.tokens = (self.tokens + elapsed_secs * self.per_sec).min(self.cap);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return true;
        }
        self.refused = self.refused.saturating_add(1);
        false
    }

    /// Сколько проверок ведро отвергло за свою жизнь. Счётчик рассмотренного:
    /// ноль отказов при живом ведре значит «потока не было», а не «ведро
    /// не работает», — и различить это можно только этим числом.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Остаток права, в проверках.
    pub fn tokens(&self) -> f64 {
        self.tokens
    }
}

/// Ёмкость карты троттла: за ней при вставке новой личности выметаются
/// протухшие вёдра. Личность попадает в карту только доказанной
/// (`LINKIDENTIFY` над установленным Link'ом), так что заполнение стоит
/// рукопожатий, а не бесплатно; но карту всё равно ограничиваем, чтобы
/// включённый троттл сам не стал утечкой памяти.
const THROTTLE_MAP_CAP: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct ThrottleBucket {
    rejects: u32,
    window_start: f64,
}

/// `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): счётчик отказов на **доказанную
/// личность** со скользящим окном. После `after` отказов в окне `window`
/// секунд личность считается затроттленной, и оба плеча (заливка и синк)
/// отвечают ей `0xF6`, пока окно не истечёт.
///
/// Кормится отказами заливки; проверяется на обоих плечах. Ключ — хеш ЯДРА
/// ключей: анонимный путь (без Link'а) не троттлится вовсе — у него нет
/// личности, и его сдерживают штампы и глобальный бюджет.
///
/// ⚠️ Это **инструмент оператора**, не анти-DoS: новая личность бесплатна и
/// обнуляет счётчик (см. [`crate::config::PropagationConfig::
/// throttle_after_rejects`]). `after == 0` — выключено.
#[derive(Debug)]
pub struct PropagationThrottle {
    after: u32,
    window: f64,
    seen: std::collections::HashMap<[u8; min_identity::ADDRESS_LEN], ThrottleBucket>,
}

impl PropagationThrottle {
    /// `after` отказов в окне `window_secs` секунд ⇒ троттл. `after == 0` —
    /// выключено.
    pub fn new(after: u32, window_secs: f64) -> Self {
        Self {
            after,
            window: window_secs,
            seen: std::collections::HashMap::new(),
        }
    }

    pub fn from_config(cfg: &crate::config::PropagationConfig) -> Self {
        Self::new(cfg.throttle_after_rejects, cfg.throttle_secs as f64)
    }

    pub fn is_disabled(&self) -> bool {
        self.after == 0
    }

    /// Записать отказ доказанной личности. No-op при выключенном троттле или
    /// недоказанной личности. Окно скользит: отказ старше окна обнуляет счёт.
    pub fn record_reject(&mut self, verified_identity: Option<[u8; 64]>, now: f64) {
        if self.is_disabled() {
            return;
        }
        let Some(core) = core_hash_of(verified_identity) else {
            return;
        };
        if self.seen.len() >= THROTTLE_MAP_CAP && !self.seen.contains_key(&core) {
            let w = self.window;
            self.seen.retain(|_, b| now - b.window_start <= w);
        }
        let bucket = self.seen.entry(core).or_insert(ThrottleBucket {
            rejects: 0,
            window_start: now,
        });
        if now - bucket.window_start > self.window {
            bucket.rejects = 0;
            bucket.window_start = now;
        }
        bucket.rejects = bucket.rejects.saturating_add(1);
    }

    /// Затроттлена ли личность сейчас: ≥ `after` отказов в живом окне.
    pub fn is_throttled(&self, verified_identity: Option<[u8; 64]>, now: f64) -> bool {
        if self.is_disabled() {
            return false;
        }
        let Some(core) = core_hash_of(verified_identity) else {
            return false;
        };
        self.seen
            .get(&core)
            .is_some_and(|b| now - b.window_start <= self.window && b.rejects >= self.after)
    }
}

/// Lifetime of a queued envelope, counted from local receipt: LXMF
/// `MESSAGE_EXPIRY`, 30 days. The TTL-GC of the queue uses it.
pub const PROP_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// `PROP-SEEN-TABLE`: how long the node remembers an envelope that left its
/// queue (delivered or expired). 60 days, `2 × PROP_TTL_MS` — decision
/// 2026-09-19 (F5 of `plans/prop-peer-sync.md`).
///
/// Why not shorter than twice the queue TTL: a queue row's age counts from
/// LOCAL receipt and restarts on every hop (the envelope carries no creation
/// time), so a copy can circulate longer than one queue lifetime, and a seen
/// window shorter than that lets an old copy come back as new mail (risk R6).
pub const SEEN_TTL_MS: i64 = 2 * PROP_TTL_MS;
const _: () = assert!(
    SEEN_TTL_MS >= 2 * PROP_TTL_MS,
    "the seen table must outlive two queue lifetimes (plans/prop-peer-sync.md R6)"
);

/// `transient_id` конверта — первые 16 байт `SHA-256` его байт
/// (`plans/prop-peer-sync.md` §1).
///
/// Функция ОДНИХ БАЙТ, и на этом стоит весь слой 3: на каждой ноде цепочки
/// один и тот же конверт получает один и тот же id без всякого согласования,
/// поэтому дедуп очереди и seen-таблица узнают эхо, пришедшее кружным путём.
pub fn transient_id_of(envelope_bytes: &[u8]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(envelope_bytes);
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&hash[..16]);
    tid
}

/// C-S2 SEC-3: сохранить propagation envelope в очередь opaque (без decrypt'а).
/// `tid` детерминирован = первые 16B SHA-256(envelope) → дубликаты
/// (captured-replay) дедупятся на propagation-уровне.
///
/// Возвращает [`IngestOutcome`], а не `bool`: у отказа теперь есть адресат
/// (`PKT-F10b-UPLOAD-REJECT-SILENT`), и «дубликат» с «не оплачено» разъезжаются.
///
/// Порядок проверок — от дешёвых к дорогим: разбор заголовка (микросекунды) →
/// оплата (один workblock, единицы мс) → запись. Обратный порядок дал бы
/// бесплатный CPU-DoS: заставить ноду считать PoW-проверку мусора.
///
/// `work` — ведро [`StampWorkBudget`]: порядок «дешёвое раньше дорогого»
/// сам по себе бесплатного CPU-DoS не закрывает, потому что дорогое всё
/// равно считается на КАЖДОМ конверте, который дошёл до оплаты
/// (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`).
pub fn ingest_propagation_envelope(
    store: &Store,
    envelope_bytes: &[u8],
    now_ms: i64,
    policy: IngestPolicy,
    work: &mut StampWorkBudget,
) -> IngestOutcome {
    use min_crypto::propagation::parse_envelope_outer;

    let outer = match parse_envelope_outer(envelope_bytes) {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = ?e, "propagation envelope parse_outer failed");
            return IngestOutcome::Rejected(UploadReject::InvalidData);
        }
    };

    // `PROP-NO-ADMISSION-NO-THROTTLE`: допуск — РАНЬШЕ оплаты. «Сюда не
    // пускают» отвергается до любой работы над штампом, и своим кодом:
    // незнакомцу при приватной ноде платить незачем — его всё равно не примут.
    if !policy.admitted {
        tracing::warn!(
            dest = %hex::encode(outer.dest_hash),
            "propagation ingest: загружающий не в allow-списке допуска — drop (NotAdmitted)"
        );
        return IngestOutcome::Rejected(UploadReject::NotAdmitted);
    }

    // `PROP-ENVELOPE-SINGLE-PACKET-SKIPS-REPLAY-GATE`: дедуп — РАНЬШЕ оплаты.
    // Повтор уже принятого конверта отличим одним SHA-256 по его байтам и
    // одним индексным `SELECT`'ом, тогда как проверка штампа стоит целый
    // workblock (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: 2.78 мс на
    // 90 байтах). Порядок ничего не пропускает: в очереди лежит только то,
    // что уже прошло оплату, поэтому «дубль» здесь не может оказаться
    // неоплаченным конвертом, а неоплаченный — дублем.
    let tid = transient_id_of(envelope_bytes);
    match store.propagation_contains(&tid) {
        Ok(true) => return IngestOutcome::Duplicate,
        Ok(false) => {}
        // Спросить не смогли — не выдаём догадку за факт: идём общим путём,
        // где ту же строку поймает `ON CONFLICT(transient_id) DO NOTHING`.
        Err(e) => tracing::warn!(error = %e, "propagation_contains до оплаты сорвался"),
    }
    // `PROP-SEEN-TABLE`: the same envelope that already left the queue by the
    // end of its life (delivered, or expired) is an echo, not new mail — the
    // live queue alone forgot it the moment the row was deleted. Same place
    // as the queue check: before the stamp, for the same reason.
    //
    // A failed lookup is NOT waved through: unlike the queue there is no
    // conflict clause behind it to catch the repeat, and storing a
    // delivered envelope again delivers it twice. Silence (`NodeFault`) reads
    // as "retry" to the uploader.
    match store.propagation_seen_contains(&tid) {
        Ok(true) => return IngestOutcome::Duplicate,
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "propagation_seen_contains failed before the stamp");
            return IngestOutcome::NodeFault;
        }
    }

    // Оплата требуется, только если оператор не впустил этого загружающего.
    let must_pay = policy.enforce_stamps && !policy.uploader_allowed_unstamped;
    if must_pay {
        // `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`: право посчитать
        // workblock берётся ДО самого workblock'а. Иначе порядок «дешёвое
        // раньше дорогого» защищает только от повторов: у свежего мусора
        // свой хеш, дедуп его пропускает, и дорогое считается на каждом.
        if !work.try_spend(now_ms) {
            tracing::warn!(
                refused = work.refused(),
                per_sec = STAMP_WORK_CHECKS_PER_SEC,
                "propagation ingest: бюджет проверок штампа исчерпан — 0xF6 до работы"
            );
            return IngestOutcome::Rejected(UploadReject::Throttled);
        }
        if !crate::stamp::validate_envelope_stamp(envelope_bytes, policy.stamp_cost) {
            tracing::warn!(
                version = outer.version,
                stamped = outer.stamp.is_some(),
                cost = policy.stamp_cost,
                "propagation ingest: конверт без валидного envelope-штампа — drop (PKT-F10b)"
            );
            return IngestOutcome::Rejected(UploadReject::InvalidStamp);
        }
    }

    let stored = match store.propagation_store(&tid, &outer.dest_hash, envelope_bytes, now_ms, None)
    {
        Ok(stored) => stored,
        Err(e) => {
            tracing::warn!(error = %e, "propagation_store (envelope) failed");
            return IngestOutcome::NodeFault;
        }
    };

    // Потолки применяются ПОСЛЕ вставки (порт `clean_message_store`): решение
    // «кто лишний» принимается по весу над всей очередью, включая новичка, —
    // иначе свежий флуд всегда выигрывал бы у старых честных строк.
    //
    // `PROP-EVICT-AFTER-ACCEPT-SILENT`: этот же вызов может унести и сам
    // новичок — у свежей строки возраст в весе зажат единицей, поэтому вес
    // сводится к размеру, и крупный конверт перевешивает старую мелочь. Сама
    // политика верна и остаётся нетронутой: защити мы новичка от конкурса,
    // флудер вытеснял бы честные старые строки гарантированно. Врал здесь
    // ИСХОД — `Stored` возвращался независимо от того, пережил ли конверт
    // вытеснение. Поэтому лечим не вытеснение, а ответ клиенту.
    if stored {
        match store.propagation_evict_to_fit(
            now_ms,
            policy.max_queue_bytes,
            policy.max_queue_bytes_per_dest,
        ) {
            Ok(n) if n > 0 => {
                tracing::info!(evicted = n, "propagation queue: вытеснено по потолку")
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "propagation_evict_to_fit failed"),
        }
        // Спрашиваем хранилище, а не считаем по возвращённому числу: удалить
        // могли и чужие строки, и нашу, и обе сразу — различить это по счётчику
        // нельзя.
        match store.propagation_contains(&tid) {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    tid = %hex::encode(tid),
                    size = envelope_bytes.len(),
                    "propagation ingest: конверт вытеснен тем же вызовом, что его принял — отказ вместо молчания"
                );
                return IngestOutcome::Rejected(UploadReject::QueueFull);
            }
            // Спросить не смогли — не выдаём догадку за факт: молчание
            // (`NodeFault`) клиент прочитает как «повтори», а ложный `Stored`
            // стоил бы ему сообщения.
            Err(e) => {
                tracing::warn!(error = %e, "propagation_contains после вытеснения сорвался");
                return IngestOutcome::NodeFault;
            }
        }
    }
    if stored {
        IngestOutcome::Stored
    } else {
        IngestOutcome::Duplicate
    }
}

/// Сохранить пачку сырых LXMF wire-сообщений в propagation-очередь.
/// Неразбираемые сообщения пропускаются (warn). При `enforce_stamps`
/// сообщения с невалидным stamp-PoW отбрасываются (SEC-2). Дубликаты
/// (по `transient_id`) игнорируются. Возвращает число НОВЫХ сохранённых.
///
/// ⚠️ **Production-вызовов НЕТ** (проверено grep'ом по всему workspace,
/// 2026-07-30): единственные caller'ы — `#[cfg(test)]` этого же файла.
/// Прод-путь plain-батча удалён под CC-1 (`handlers.rs`: «legacy propagation
/// batch (без envelope) — drop»), а живой конверт сюда не попадает. Функция
/// оставлена как единственный consumer byte-exact порта `crate::stamp`
/// (cross-tested против golden из настоящего python-LXMF) — удалять её
/// вместе с этим покрытием не за что, но **строить на ней планы нельзя**:
/// the anti-spam premise that broadcast stamp-PoW can reuse this function
/// («главный готовый рычаг») is false for exactly that reason (`PKT-F10`).
pub fn ingest_propagation_batch(
    store: &Store,
    messages: &[Vec<u8>],
    now_ms: i64,
    enforce_stamps: bool,
) -> usize {
    // SEC: cap на размер батча — иначе клиент мог скормить propagation-ноде
    // батч из сотен тысяч сообщений (parse+insert каждого = CPU/IO DoS).
    const MAX_BATCH_INGEST: usize = 512;
    if messages.len() > MAX_BATCH_INGEST {
        tracing::warn!(
            total = messages.len(),
            cap = MAX_BATCH_INGEST,
            "propagation ingest: batch обрезан (flood guard)"
        );
    }
    let messages = &messages[..messages.len().min(MAX_BATCH_INGEST)];
    let mut stored = 0usize;
    for raw in messages {
        if enforce_stamps && !crate::stamp::validate_pn_stamp(raw, crate::stamp::MIN_ACCEPTED_COST)
        {
            tracing::warn!("propagation ingest: invalid LXMF stamp-PoW — drop (SEC-2 enforce)");
            continue;
        }
        let parsed = match min_lxmf::parse(raw) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "propagation ingest: unparseable LXMF — skip");
                continue;
            }
        };
        let tid = min_lxmf::transient_id(raw);
        match store.propagation_store(&tid, &parsed.destination_hash, raw, now_ms, None) {
            Ok(true) => stored += 1,
            Ok(false) => {} // дубликат — идемпотентно
            Err(e) => {
                tracing::warn!(error = %e, "propagation_store failed");
            }
        }
    }
    stored
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_store::Store;

    fn dest_hash(recipient: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&recipient.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    #[test]
    fn ingest_stores_dedups_and_groups_by_dest() {
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let bob_d = dest_hash(&bob);
        let carol_d = dest_hash(&carol);

        let m1 = min_lxmf::build(&alice, bob_d, 1.0, b"to-bob-1");
        let m2 = min_lxmf::build(&alice, bob_d, 2.0, b"to-bob-2");
        let m3 = min_lxmf::build(&alice, carol_d, 3.0, b"to-carol");

        // Различные received_at_ms → детерминированный FIFO (вторичная
        // сортировка по transient_id срабатывала бы только при равном
        // received_at_ms — hash-порядок, не insertion).
        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&m1), 1000, false),
            1
        );
        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&m2), 1001, false),
            1
        );
        assert_eq!(ingest_propagation_batch(&store, &[m3], 1002, false), 1);
        // Повторный ingest — дедуп по transient_id, ноль новых.
        let dup = ingest_propagation_batch(&store, &[m1.clone(), m2.clone()], 2000, false);
        assert_eq!(dup, 0);

        // Группировка по получателю + FIFO по времени приёма.
        let bob_q = store.propagation_list_for_dest(&bob_d).unwrap();
        assert_eq!(bob_q.len(), 2);
        assert_eq!(bob_q[0].payload, m1); // received_at_ms 1000 < 1001
        assert_eq!(bob_q[1].payload, m2);
        assert!(bob_q[0].stamp_value.is_none()); // SEC-2 accept-all
        assert_eq!(store.propagation_list_for_dest(&carol_d).unwrap().len(), 1);
    }

    #[test]
    fn ingest_skips_unparseable_keeps_valid() {
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let good = min_lxmf::build(&alice, dest_hash(&bob), 1.0, b"ok");
        let garbage = vec![0u8; 8]; // короче LXMF-заголовка → parse Err

        let n = ingest_propagation_batch(&store, &[garbage, good.clone()], 500, false);
        assert_eq!(n, 1);
        assert_eq!(
            store
                .propagation_list_for_dest(&dest_hash(&bob))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn enforce_stamps_drops_unstamped_messages() {
        // SEC-2: при enforce_stamps обычное LXMF-сообщение БЕЗ валидного
        // PoW-stamp'а отбрасывается (последние 32B трактуются как stamp,
        // PoW почти наверняка не сошёлся). accept-all (false) — хранит.
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_d = dest_hash(&bob);
        let unstamped = min_lxmf::build(&alice, bob_d, 1.0, b"no-stamp-here");

        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&unstamped), 100, true),
            0,
            "enforce=true должен отбросить сообщение без валидного stamp"
        );
        assert!(store.propagation_list_for_dest(&bob_d).unwrap().is_empty());

        assert_eq!(
            ingest_propagation_batch(&store, &[unstamped], 101, false),
            1,
            "enforce=false (accept-all) хранит как раньше"
        );
        assert_eq!(store.propagation_list_for_dest(&bob_d).unwrap().len(), 1);
    }
}

/// `PKT-F10b`: политика приёма конверта на propagation-ноде.
///
/// Конверты здесь настоящие (`min_ratchet::offline_envelope`), а не заготовки:
/// проверяется путь целиком — от версии на wire до записи в очередь.
#[cfg(test)]
mod ingest_policy_tests {
    use super::*;
    use crate::config::PropagationConfig;
    use min_identity::{Destination, PrivateIdentity};
    use min_store::Store;

    /// Дешёвая стоимость: тест обязан считаться миллисекунды. Продуктовая 13
    /// мерится отдельно — это не место для замера цены.
    const COST: u32 = 4;

    fn recipient() -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 1568]) {
        let bob = PrivateIdentity::generate();
        let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        (bob, dest, ek)
    }

    /// Неоплаченный конверт `ver=3` — ровно то, что шлёт клиент с
    /// `upload_auth = "identify"`.
    fn unstamped_envelope(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        min_ratchet::offline_envelope::seal_offline_envelope(
            &dest,
            &bob.public().encryption_pub_bytes(),
            &ek,
            body,
        )
        .expect("seal ver=3")
    }

    /// Оплаченный конверт `ver=4`: тело + работа по его финальным байтам —
    /// та же последовательность, что в проде (`try_pq_offline_propagation`).
    fn stamped_envelope(
        bob: &PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        body: &[u8],
        cost: u32,
    ) -> Vec<u8> {
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
            &dest,
            &bob.public().encryption_pub_bytes(),
            &ek,
            body,
        )
        .expect("seal ver=4 body");
        let material = crate::stamp::envelope_stamp_material(&envelope);
        envelope.extend_from_slice(&crate::stamp::generate_envelope_stamp(&material, cost));
        envelope
    }

    fn enforcing_config() -> PropagationConfig {
        PropagationConfig {
            enforce_stamps: true,
            stamp_cost: COST,
            ..Default::default()
        }
    }

    #[test]
    fn unstamped_envelope_is_rejected_when_work_is_required() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"free ride");
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp),
            "ver=3 от незнакомца = вход без оплаты, и причина названа"
        );
        assert!(store.propagation_list_for_dest(&dest).unwrap().is_empty());
    }

    #[test]
    fn stamped_envelope_is_accepted_and_stored_byte_identical() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"paid up", COST);
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
        let q = store.propagation_list_for_dest(&dest).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(
            q[0].payload, envelope,
            "хранится конверт целиком, вместе со штампом: доставлять получателю \
             нужно ровно те байты, которые пришли"
        );
    }

    /// `PROP-EVICT-AFTER-ACCEPT-SILENT`: вытеснение может унести конверт ТЕМ ЖЕ
    /// вызовом, что его принял (у свежей строки возраст в весе зажат единицей,
    /// поэтому вес = размер). До правки функция всё равно отвечала `Stored`, и
    /// клиент — после единицы 1 — прочитал бы это как `Accepted`, то есть
    /// «лежит на ноде», хотя не лежит ничего.
    ///
    /// Политика вытеснения при этом НЕ меняется: новичок обязан участвовать в
    /// конкурсе весов, иначе флудер гарантированно вытеснял бы честные старые
    /// строки. Меняется только правдивость исхода.
    #[test]
    fn an_envelope_evicted_by_the_call_that_accepted_it_is_refused_not_stored() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, &vec![b'x'; 4096], COST);
        let gate = PropagationGate::from_config(&PropagationConfig {
            // Потолок заведомо меньше конверта ⇒ вытеснение унесёт именно его:
            // других строк в очереди нет вовсе.
            max_queue_bytes: 512,
            ..enforcing_config()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::QueueFull),
            "конверта в очереди нет — значит и `Stored` быть не может"
        );
        assert!(
            store.propagation_list_for_dest(&dest).unwrap().is_empty(),
            "и хранилище подтверждает: не лёг"
        );
    }

    /// Контрольная рука к предыдущей: тот же конверт, тот же путь, сменился
    /// ОДИН рычаг — потолок очереди. Без неё правка «отвечать QueueFull» прошла
    /// бы тест, отвечая отказом всегда.
    #[test]
    fn the_same_envelope_is_stored_when_the_ceiling_fits_it() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, &vec![b'x'; 4096], COST);
        let gate = PropagationGate::from_config(&PropagationConfig {
            max_queue_bytes: 1024 * 1024,
            ..enforcing_config()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
        assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
    }

    /// Заплатить меньше запрошенного не считается оплатой — иначе потолок
    /// стоимости у оператора не значил бы ничего.
    #[test]
    fn cheaper_stamp_is_rejected() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"underpaid", 1);
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: true,
            stamp_cost: 20,
            ..Default::default()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp)
        );
    }

    /// Оператор впустил конкретный ключ ⇒ его `ver=3` принимается. Именно
    /// этим вторая рука `upload_auth` и оплачивается — метаданными, не работой.
    #[test]
    fn allow_listed_uploader_pays_with_its_name() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"known uploader");

        let uploader = PrivateIdentity::generate();
        let pubkey64 = uploader.public_bytes();
        let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
            .unwrap()
            .hash();
        let gate = PropagationGate::from_config(&PropagationConfig {
            allow_unstamped_from: vec![hex::encode(core_hash)],
            ..enforcing_config()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.for_uploader(Some(pubkey64)),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored,
            "впущенный оператором грузит без работы"
        );
        assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
    }

    /// `LINK-PQ-UPGRADE` rule E (§5.4): the listed core bound classically AND
    /// being a configured peer's core loses the stamp exception — and nothing
    /// else: it is still admitted. Either condition alone keeps the exception.
    /// Counterfactual 10 (rule E off) turns the first arm red.
    #[test]
    fn rule_e_withholds_only_the_stamp_exception_of_a_classic_peer_core() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"peer as a client");

        let peer = PrivateIdentity::generate();
        let pubkey64 = peer.public_bytes();
        let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
            .unwrap()
            .hash();
        let gate = PropagationGate::from_config(&PropagationConfig {
            allow_unstamped_from: vec![hex::encode(core_hash)],
            ..enforcing_config()
        });

        let (policy, withheld) = gate.for_link_uploader(Some(pubkey64), true);
        assert!(withheld, "listed + classic peer core: withheld");
        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                policy,
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp),
            "the peer core pays a stamp on a classical Link"
        );

        let (policy, withheld) = gate.for_link_uploader(Some(pubkey64), false);
        assert!(!withheld);
        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                policy,
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored,
            "control: not a peer core — the exception holds"
        );

        let stranger = PrivateIdentity::generate();
        let (_, withheld) = gate.for_link_uploader(Some(stranger.public_bytes()), true);
        assert!(
            !withheld,
            "not listed: nothing to withhold, nothing counted"
        );
    }

    /// Доказать ключ мало — нужно стоять в списке. Иначе `LINKIDENTIFY` был бы
    /// не пропуском, а способом обойти оплату: назваться может кто угодно.
    #[test]
    fn identified_but_unlisted_uploader_still_pays() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"stranger with a name");

        let stranger = PrivateIdentity::generate();
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.for_uploader(Some(stranger.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Rejected(UploadReject::InvalidStamp)
        );
    }

    /// `PROP-NO-ADMISSION-NO-THROTTLE`: приватная нода (`AllowList`) отвергает
    /// незнакомца ДО оплаты, а `Open` тот же ОПЛАЧЕННЫЙ конверт принимает —
    /// рычаг сцены ровно один (членство в списке), оплата снята с уравнения.
    #[test]
    fn admission_allowlist_refuses_the_unlisted_before_payment() {
        let store_open = Store::open_in_memory().unwrap();
        let store_priv = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();

        let member = PrivateIdentity::generate();
        let member_core = hex::encode(
            min_identity::PublicIdentity::from_bytes(&member.public_bytes())
                .unwrap()
                .hash(),
        );
        let stranger = PrivateIdentity::generate();
        // Конверт ОПЛАЧЕН: если бы отказ был InvalidStamp, он бы не сработал —
        // значит красное «NotAdmitted» отвечает за допуск, а не за оплату.
        let envelope = stamped_envelope(&bob, dest, b"paid but unlisted", COST);

        // Контрфакт — Open: тот же незнакомец с тем же конвертом принят.
        let open = PropagationGate::from_config(&enforcing_config());
        assert_eq!(
            ingest_propagation_envelope(
                &store_open,
                &envelope,
                1000,
                open.for_uploader(Some(stranger.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Stored,
            "Open пускает всех — оплаченный конверт незнакомца сохранён"
        );

        // Продукт — AllowList с одним членом.
        let private = PropagationGate::from_config(&PropagationConfig {
            admission: crate::config::PropagationAdmission::AllowList,
            allowed_uploaders: vec![member_core],
            ..enforcing_config()
        });
        assert_eq!(
            ingest_propagation_envelope(
                &store_priv,
                &envelope,
                1000,
                private.for_uploader(Some(stranger.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Rejected(UploadReject::NotAdmitted),
            "приватная нода не пускает незнакомца, хотя конверт оплачен"
        );
        // Анонимный путь (Link'а нет ⇒ личности нет) — тоже не допущен.
        assert_eq!(
            ingest_propagation_envelope(
                &store_priv,
                &envelope,
                1000,
                private.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::NotAdmitted),
            "приватная нода не пускает анонима"
        );
        // Член списка — допущен; оплаченный конверт сохранён.
        assert_eq!(
            ingest_propagation_envelope(
                &store_priv,
                &envelope,
                1000,
                private.for_uploader(Some(member.public_bytes())),
                &mut StampWorkBudget::unlimited(),
            ),
            IngestOutcome::Stored,
            "член списка проходит допуск"
        );
        assert_eq!(
            store_priv.propagation_list_for_dest(&dest).unwrap().len(),
            1
        );
    }

    /// `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): N отказов подряд от одной
    /// личности → `0xF6`, а по истечении окна троттл снимается. Композиция
    /// ровно та, что в `node_loop`: ingest-отказ кормит счётчик, следующий
    /// запрос его читает.
    #[test]
    fn throttle_after_n_rejects_then_clears_after_window() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let uploader = PrivateIdentity::generate();
        let vi = Some(uploader.public_bytes());
        let gate = PropagationGate::from_config(&enforcing_config());

        // after=3, окно 60 с.
        let mut throttle = PropagationThrottle::new(3, 60.0);

        // Три неоплаченных заливки подряд: каждая отвергается и кормит счётчик.
        for i in 0..3 {
            assert!(
                !throttle.is_throttled(vi, 0.0),
                "до порога ({i}) ещё не затроттлен"
            );
            let envelope = unstamped_envelope(&bob, dest, b"free ride");
            let ingest = ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.for_uploader(vi),
                &mut StampWorkBudget::unlimited(),
            );
            assert!(ingest.reject().is_some(), "неоплаченный конверт отвергнут");
            throttle.record_reject(vi, 0.0);
        }

        // Порог достигнут — следующий запрос затроттлен (оба плеча читают это).
        assert!(throttle.is_throttled(vi, 0.0), "3 отказа в окне ⇒ 0xF6");
        // Окно истекло — троттл снят.
        assert!(
            !throttle.is_throttled(vi, 61.0),
            "за окном троттл снимается (TTL)"
        );
    }

    /// Выключенный троттл и анонимный путь — no-op: `after = 0` не троттлит
    /// никогда, а без доказанной личности троттлить нечего (аноним сдержан
    /// штампами и бюджетом).
    #[test]
    fn throttle_disabled_and_anonymous_are_noops() {
        let uploader = PrivateIdentity::generate();
        let vi = Some(uploader.public_bytes());

        // Выключен (after=0): сколько ни корми — не троттлит.
        let mut off = PropagationThrottle::new(0, 60.0);
        assert!(off.is_disabled());
        for _ in 0..100 {
            off.record_reject(vi, 0.0);
        }
        assert!(!off.is_throttled(vi, 0.0), "after=0 не троттлит никогда");

        // Включён, но личности нет — record и is_throttled оба no-op.
        let mut on = PropagationThrottle::new(1, 60.0);
        for _ in 0..100 {
            on.record_reject(None, 0.0);
        }
        assert!(!on.is_throttled(None, 0.0), "аноним не троттлится");
    }

    /// `enforce_stamps = false` — нода без анти-спама. Валидная конфигурация
    /// (и ровно то, что было до `PKT-F10b`), поэтому проверяется явно.
    #[test]
    fn disabled_enforcement_accepts_unstamped() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"open node");
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: false,
            ..Default::default()
        });

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
    }

    /// Потолок применяется на самом ingest'е, а не только по таймеру: иначе
    /// между уборками очередь растёт без границ — а флудеру нужен ровно этот
    /// промежуток.
    #[test]
    fn per_dest_cap_is_applied_at_ingest() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        // Конверт ≈1.7 КБ (ML-KEM ct) ⇒ потолок в 4 КБ держит две штуки.
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: false,
            max_queue_bytes_per_dest: 4096,
            ..Default::default()
        });

        for i in 0..5u8 {
            let envelope = unstamped_envelope(&bob, dest, &[b'a' + i; 32]);
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000 + i as i64,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited(),
            );
        }

        let total: i64 = store
            .propagation_list_for_dest(&dest)
            .unwrap()
            .iter()
            .map(|e| e.payload.len() as i64)
            .sum();
        assert!(
            total <= 4096,
            "очередь получателя удержана под потолком: {total} Б"
        );
        assert!(
            !store.propagation_list_for_dest(&dest).unwrap().is_empty(),
            "вытеснение не должно опустошать очередь целиком"
        );
    }

    /// Повторная заливка того же конверта — **не отказ**. До разложения `bool`
    /// оба исхода были `false`, и сигнализация отвергала бы каждую честную
    /// ретрансмиссию клиента, который просто не дождался proof'а.
    #[test]
    fn a_repeated_upload_is_a_duplicate_and_never_a_refusal() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"sent twice", COST);
        let gate = PropagationGate::from_config(&enforcing_config());

        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &envelope,
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Stored
        );
        let second = ingest_propagation_envelope(
            &store,
            &envelope,
            1001,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited(),
        );
        assert_eq!(second, IngestOutcome::Duplicate);
        assert!(second.accepted(), "дубликат принят, а не отвергнут");
        assert_eq!(second.reject(), None, "дубликату отказывать не за что");
        assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
    }

    /// Мусор вместо конверта — тоже названный отказ, но другим кодом: клиент
    /// должен отличать «твои байты не конверт» от «твой конверт не оплачен».
    #[test]
    fn bytes_that_are_not_an_envelope_are_refused_as_invalid_data() {
        let store = Store::open_in_memory().unwrap();
        let gate = PropagationGate::from_config(&enforcing_config());
        assert_eq!(
            ingest_propagation_envelope(
                &store,
                &[0xC0, 0x00, 0x01],
                1000,
                gate.anonymous(),
                &mut StampWorkBudget::unlimited()
            ),
            IngestOutcome::Rejected(UploadReject::InvalidData)
        );
    }
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT`: кодек сигнала отказа в заливке.
#[cfg(test)]
mod upload_verdict_tests {
    use super::*;

    /// Числа сверены с `LXMPeer.py:24-30` — не «какие-то два свободных байта».
    #[test]
    fn reject_codes_are_the_same_numbers_lxmf_uses() {
        assert_eq!(UploadReject::InvalidData.to_byte(), 0xF4);
        assert_eq!(UploadReject::InvalidStamp.to_byte(), 0xF5);
        assert_eq!(
            UploadReject::from_byte(0xF4),
            Some(UploadReject::InvalidData)
        );
        assert_eq!(
            UploadReject::from_byte(0xF5),
            Some(UploadReject::InvalidStamp)
        );
        // `ERROR_THROTTLED` (`0xF6`) теперь портирован — механизм завёл
        // `PROP-NO-ADMISSION-NO-THROTTLE`.
        assert_eq!(UploadReject::Throttled.to_byte(), 0xF6);
        assert_eq!(UploadReject::from_byte(0xF6), Some(UploadReject::Throttled));
    }

    #[test]
    fn verdict_body_is_version_then_code_and_round_trips() {
        assert_eq!(
            encode_upload_verdict(UploadVerdict::Rejected(UploadReject::InvalidStamp)),
            [0x01, 0xF5]
        );
        assert_eq!(
            decode_upload_verdict(&[0x01, 0xF5]),
            Some(UploadVerdict::Rejected(UploadReject::InvalidStamp))
        );
        assert_eq!(encode_upload_verdict(UploadVerdict::Accepted), [0x01, 0x01]);
        assert_eq!(
            decode_upload_verdict(&[0x01, 0x01]),
            Some(UploadVerdict::Accepted)
        );
        // Чужая версия / чужая длина / незнакомый код — молчим, а не гадаем.
        assert_eq!(decode_upload_verdict(&[0x02, 0xF5]), None);
        assert_eq!(decode_upload_verdict(&[0x01, 0xF5, 0x00]), None);
        assert_eq!(decode_upload_verdict(&[0x01]), None);
        assert_eq!(decode_upload_verdict(&[0x01, 0x00]), None);
    }

    /// Код приёма обязан не совпасть ни с одним кодом таблицы ошибок LXMF —
    /// включая `ERROR_THROTTLED` (`0xF6`), теперь портированный. Без этой руки
    /// «принято» и «придержано» когда-нибудь приехали бы одним байтом.
    #[test]
    fn the_accept_code_cannot_collide_with_any_lxmf_error_code() {
        for err in [0xF4u8, 0xF5, 0xF6] {
            assert_ne!(
                PROP_VERDICT_ACCEPTED, err,
                "код приёма занял место кода ошибки LXMF"
            );
        }
        // `ERROR_THROTTLED` теперь разбирается как отказ, а не «принято».
        assert_eq!(
            UploadVerdict::from_byte(0xF6),
            Some(UploadVerdict::Rejected(UploadReject::Throttled)),
        );
        // Наш собственный диапазон тесен (`0x01` приём, `0x02` очередь полна,
        // `0x03` не допущен), и столкновение внутри него читалось бы как
        // «принято» на отказе. Список — все варианты отказа; новый обязан
        // попасть под эту руку.
        for reject in [
            UploadReject::QueueFull,
            UploadReject::NotAdmitted,
            UploadReject::InvalidData,
            UploadReject::InvalidStamp,
            UploadReject::Throttled,
        ] {
            assert_ne!(
                PROP_VERDICT_ACCEPTED,
                reject.to_byte(),
                "код приёма совпал с кодом отказа {reject:?}"
            );
            assert_eq!(
                UploadVerdict::from_byte(reject.to_byte()),
                Some(UploadVerdict::Rejected(reject)),
                "код отказа обязан разбираться отказом, а не приёмом"
            );
        }
    }

    /// Контрольная рука к выбору байта `0x12`: он обязан не совпасть ни с одним
    /// контекстом, который разбирает `handlers::handle_incoming_link_data`, —
    /// иначе вердикт уехал бы в чужую ветку демукса.
    #[test]
    fn verdict_context_collides_with_nothing_the_link_dispatch_knows() {
        let known = [
            min_packet::CONTEXT_NONE,
            min_packet::CONTEXT_RATCHET,
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            min_packet::CONTEXT_KEEPALIVE,
            min_packet::CONTEXT_LINKCLOSE,
            min_packet::LRRTT_CONTEXT,
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            min_packet::request::REQUEST_CONTEXT,
            min_packet::request::RESPONSE_CONTEXT,
            min_packet::channel::CHANNEL_CONTEXT,
        ];
        assert!(!known.contains(&PROPAGATION_VERDICT_CONTEXT));
        // Resource-диапазон разбирается раньше демукса — по `is_resource_context`.
        assert!(!crate::resource_session::is_resource_context(
            PROPAGATION_VERDICT_CONTEXT
        ));
    }

    /// Пакет обязан быть читаем ровно тем же `open_link`, которым его прочтёт
    /// клиент, — и в противоположном направлении (`dir` отправителя).
    #[test]
    fn verdict_packet_opens_with_the_peers_directional_key() {
        let link_id = [0x7Au8; min_packet::LINK_ID_LEN];
        let dk = [0x5Cu8; 64];
        for verdict in [
            UploadVerdict::Rejected(UploadReject::InvalidStamp),
            UploadVerdict::Accepted,
        ] {
            let pkt =
                build_upload_verdict_packet(link_id, &dk, min_crypto::LINK_DIR_RESPONDER, verdict);
            assert_eq!(pkt.context, PROPAGATION_VERDICT_CONTEXT);
            let (_flags, plain) = min_crypto::open_link(
                &dk,
                &link_id,
                min_crypto::LINK_DIR_RESPONDER,
                &pkt.encrypted_token,
            )
            .expect("клиент открывает вердикт ключом того же Link'а");
            assert_eq!(decode_upload_verdict(&plain), Some(verdict));
        }
    }
}
