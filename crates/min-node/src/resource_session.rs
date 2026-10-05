// SPDX-License-Identifier: Apache-2.0
//! Resource↔Link coupling (R4a). Per-Link Resource-сессии +
//! context-router. Зеркало sans-io: работает на УЖЕ расшифрованном
//! plaintext (caller сделал `token.decrypt`, как `handlers.rs`),
//! отдаёт пакеты-к-отправке (caller Token-шифрует в DataPacket).
//!
//! **Deliberate deviation from RNS:** an RNS Resource encrypts its own
//! stream and does not let the Link encrypt the parts again. Min seals
//! every part under the Link AEAD (`ResourceLinkContext::outer_seal`);
//! under it the stream is XORed with an XChaCha20 keystream keyed from
//! the Link key and the resource hash (`min_crypto::xor_resource_stream`).
//! That inner layer adds no bytes and carries no MAC. It whitens the
//! stream, so repeated chunks do not collide on `map_hash`, and keeps a
//! part that ever misses `outer_seal` from reaching the air in clear.
//!
//! Resource sans-io ядро (R0–R3) + Link-initiator (R4a-pre) уже
//! verified; здесь — склейка + демультиплексирование нескольких
//! одновременных Resource по resource-hash (advisor-инвариант).

use min_packet::resource::{
    unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement, RESOURCE_ADV_CONTEXT,
    RESOURCE_CONTEXT, RESOURCE_HASH_LEN, RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT,
    RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
};
use min_resource::consts::{MAX_PROOF_KNOCKS, SDU};
use min_resource::receiver::{AssembleOutcome, PartOutcome, ProofEcho, ResourceReceiver, RxTick};
use min_resource::sender::{ResourceSender, SenderError, TxTick};
use std::collections::HashMap;
use std::collections::VecDeque;
use zeroize::Zeroizing;

/// Пакет к отправке: `(context_byte, plaintext_payload)`. Caller
/// Token-шифрует payload и шлёт `DataPacket::new_for_link`.
pub type OutPacket = (u8, Vec<u8>);

/// `RES-INCOMING-UNCAPPED`: сколько входящих Resource'ов Link принимает
/// ОДНОВРЕМЕННО.
///
/// Число не выбрано, а взято с того конца провода, где одновременность
/// порождается. Единственная сцена, где её много, — синк почты: клиент
/// запрашивает следующую страницу по ответу на `want`, НЕ дожидаясь тел
/// (сопоставить входящий Resource со страницей нечем — `transient_id` в нём
/// не написан), поэтому в худшем случае на Link'е живёт
/// `(1 + MAX_SYNC_ROUNDS) × MAX_SYNC_IDS` передач. Это число уже выведено и
/// объяснено у [`crate::propagation_sync::MAX_SYNC_ROUNDS`]; берём его
/// оттуда, а не переписываем сюда литералом.
///
/// Меньше — сломало бы синк почты; больше — не нужно ни одной честной сцене.
pub const MAX_INCOMING_RESOURCES: usize =
    (1 + crate::propagation_sync::MAX_SYNC_ROUNDS as usize) * crate::propagation_sync::MAX_SYNC_IDS;

/// `RES-INCOMING-UNCAPPED`: потолок суммарно ОБЪЯВЛЕННЫХ байт одновременных
/// входящих Resource'ов Link'а.
///
/// Без него потолок на число не закрывает исчерпание: 144 приёмника по
/// `MAX_TRANSFER_SIZE` — это 144 МиБ на один Link, то есть «кап есть, а
/// исчерпание осталось». Два потолка закрывают РАЗНЫЕ нападения и порознь не
/// заменяют друг друга: на число — поток крошечных объявлений (бюджет их не
/// замечает), на байты — десяток огромных (число их не замечает).
///
/// Величина — вдвое от `config::DEFAULT_MAX_QUEUE_BYTES_PER_DEST` = 4 МиБ:
/// столько почты отдающая сторона вообще хранит на одного получателя, то есть
/// столько синк и способен привезти за сессию. Удвоение — на то, чтобы
/// обычная передача того же Link'а (вложение, PQ-бандл) не соревновалась с
/// синком за бюджет.
pub const MAX_INCOMING_BYTES: usize = 2 * 4 * 1024 * 1024;

/// `LINK-BUDGET-PRODUCT`: во что обходится РАЗМЕТКА объявленных байт.
///
/// `ResourceReceiver::accept` выделяет `vec![None; total_parts]` дважды —
/// под части (`Option<Vec<u8>>`) и под hashmap (`Option<[u8;4]>`) — то есть
/// платит за объявление ДО единого байта тела. Замер
/// `min-node/tests/link_markup_budget.rs` на боевом `SDU`: **31.2 Б на
/// часть**, 619.5 КиБ на полный бюджет Link'а.
///
/// `sdu` берётся параметром, а не константой, намеренно: связь «разметка —
/// линейная функция объявленных байт» держится только при фиксированном SDU,
/// и при интеропе с чужим MTU порвётся. Параметр делает это видимым.
///
/// ⚠️ **Это НИЖНЯЯ граница, и промах в опасную сторону.** Формула считает
/// только два вектора и не видит ни самой структуры `ResourceReceiver`, ни
/// её `hash`/`random_hash`. Сверка с аллокатором
/// (`tests/link_markup_budget.rs`, рука «формула против аллокатора»): **99.6%**
/// от факта на крупных объявлениях и **92.6%** на мелких, то есть занижение
/// до 7.4%. Бюджет поверх неё считает нападение дешевле, чем оно есть;
/// сверка держит расхождение в полосе ±15% и покраснеет, если оно уедет.
pub fn markup_bytes_for(declared_bytes: usize, sdu: usize) -> usize {
    if sdu == 0 {
        return 0;
    }
    let parts = declared_bytes.div_ceil(sdu);
    parts * (PART_SLOT_BYTES + MAPHASH_SLOT_BYTES)
}

/// `Option<Vec<u8>>` — ниша указателя, поэтому размер равен `Vec`.
const PART_SLOT_BYTES: usize = std::mem::size_of::<Option<Vec<u8>>>();
/// `Option<[u8; MAPHASH_LEN]>` — ниши нет, выравнивание 1, отсюда +1 байт.
const MAPHASH_SLOT_BYTES: usize = std::mem::size_of::<Option<[u8; 4]>>();

/// Завершённый входящий Resource: `(original_hash, data)`.
pub type CompletedResource = (Vec<u8>, Vec<u8>);

/// Результат маршрутизации одного входящего RESOURCE-пакета.
#[derive(Debug, Default)]
pub struct RouterOut {
    /// Пакеты к отправке (parts/HMU/REQ/PRF) в порядке.
    pub sends: Vec<OutPacket>,
    /// Если входящий Resource собран — `(resource_hash, payload)`.
    pub completed: Option<CompletedResource>,
    /// Исходящий Resource подтверждён proof'ом (resource_hash).
    pub delivered: Option<Vec<u8>>,
    /// PKT-F8: получатель отверг наш исходящий Resource (`RESOURCE_RCL`) —
    /// его приём сдался по retry-timeout. Зеркало `Resource._rejected()`
    /// (`Resource.py:1106-1117`), который в RNS немедленно зовёт callback
    /// приложения. Отдельно от `delivered`: это провал, а не доставка.
    pub rejected: Option<Vec<u8>>,
    /// MSGR-ATTACH-progress: текущий прогресс sender'а (rhash, [0.0..1.0])
    /// если данная маршрутизация продвинула отправку. None — прогресс
    /// не изменился (ничего не posted).
    pub outgoing_progress: Option<(Vec<u8>, f32)>,
    /// PKT-F1: на входящий part ответили ПОВТОРНЫМ `RESOURCE_PRF` из
    /// TIME_WAIT-следа — то есть механизм починки одноразового proof'а реально
    /// сработал (а не просто был включён). Метрика, не действие.
    pub proof_echo: bool,
    /// MSGR-ATTACH-progress-rx: текущий прогресс receiver'а (rhash, [0.0..1.0])
    /// если данный пакет продвинул приём. None — ничего не продвинулось
    /// (чужой part / уже Complete / corrupt). Ключ = rhash, потому что
    /// у receiver'а нет send_id (его присвоил отправитель); UI рисует
    /// placeholder per-rhash и удаляет на LxmfReceived completion.
    pub incoming_progress: Option<(Vec<u8>, f32)>,
    /// `PKT-F20`: REQ, порождённые ХОДОМ ПРИЁМА — окно закрылось
    /// (`PartOutcome::NeedRequest`) либо пришёл HMU-continuation. Пара к
    /// [`ResourceTick::timeout_requests`], который считает REQ по молчанию.
    ///
    /// Зачем разделять. На проводе оба — один и тот же `RESOURCE_REQ` (0x03),
    /// и `PktCtx::ResourceReq` в min-sim их складывает. Но означают они
    /// противоположное: оконный REQ = передача идёт, таймаутный = она
    /// простояла целое окно `part_rtx_timeout`. Без различителя «дорого,
    /// потому что много ретрансмитов» неотличимо от «дорого, потому что
    /// простаиваем», а лечения у них разные.
    pub window_requests: u64,
    /// `RES-INCOMING-UNCAPPED`: отказы принять входящий Resource, РАЗЛОЖЕННЫЕ
    /// по причинам. Одним счётчиком они неразличимы, а лечатся разным:
    /// «объявление больше потолка» — чужой или битый отправитель, «мест нет» —
    /// поток объявлений, «бюджет исчерпан» — поток крупных объявлений.
    ///
    /// Разложение здесь не роскошь: до этой правки отказ `accept` вообще
    /// проглатывался молча (`let Ok(rx) = … else { return }`), то есть уже
    /// стоявший потолок на `total_parts` не был виден ни одному прогону.
    pub refused_oversize: u64,
    pub refused_sessions: u64,
    pub refused_bytes: u64,
    /// `LINK-BUDGET-PRODUCT`: входящие Resource'ы, ДОШЕДШИЕ до `accept`.
    ///
    /// Пара к трём `refused_*` и без неё они неполны: ноль отказов значит
    /// «потолок не сработал» и «до потолка никто не дошёл» одновременно, а
    /// это разные состояния. Замер `link_markup_budget.rs` говорит, во что
    /// обходится состояние; этот счётчик — сколько раз до него дошли.
    pub accepted: u64,
    /// `INBOUND-MTU-UNENFORCED`: part'ы, отвергнутые по длине.
    ///
    /// Счётчик, а не молчаливый дроп, ровно по уроку
    /// `RELAY-DOES-NOT-CHECK-MTU`: там дословно применённое «ронять по
    /// потолку» убило групповую доставку, и цену этого показал только лог.
    /// Здесь потолок не про MTU (кадр законно бывает 64 КиБ — preauth-
    /// фрагменты, сам Resource), а про инвариант самого протокола Resource:
    /// нарезка считалась от `sdu`, значит part длиннее `sdu` невалиден
    /// независимо от того, каким кадром он приехал.
    pub refused_part_len: u64,
}

/// Per-Link Resource-состояние. `outgoing`/`incoming` keyed by
/// resource-hash (32B) — демультиплексор нескольких одновременных
/// Resource поверх одного Link (advisor-инвариант).
pub struct ResourceLinkState {
    /// SEC-4: long-lived copy of session key — zeroize-on-drop.
    derived_key: Zeroizing<[u8; 64]>,
    outgoing: HashMap<Vec<u8>, ResourceSender>,
    incoming: HashMap<Vec<u8>, ResourceReceiver>,
    /// PKT-F1: следы уже собранных входящих Resource'ов (TIME_WAIT). Ключ тот
    /// же resource-hash, что у `incoming`, — приёмник ПЕРЕЕЗЖАЕТ сюда при
    /// сборке, поэтому одновременно в двух картах не живёт.
    echoes: HashMap<Vec<u8>, ProofEcho>,
    /// PKT-F1: потолок стуков отправителя (`0` — механизм выключен целиком:
    /// ни стуков, ни TIME_WAIT-следов). Драйвер обновляет из конфига узла,
    /// как и `rtt`.
    proof_knocks: u32,
    /// RNS-C2-S3b: измеренный link-RTT (сек), если известен (LRRTT). Применяется
    /// к part-rtx-таймауту КАЖДОГО нового sender/receiver. `None` → консервативный
    /// ASSUMED_RTT-default (нулевая регрессия для линков без RTT).
    rtt: Option<f64>,
    /// `RES-WARM-WINDOW`: окно, которым закончился ПОСЛЕДНИЙ входящий Resource
    /// этого Link'а (`Link.last_resource_window`, `Link.py:1284`). Новый
    /// приёмник стартует с него вместо холодного `WINDOW = 4`.
    ///
    /// Только входящие — как у RNS: окно приёмника наблюдаемо только на
    /// приёме, у отправителя его нет. И только `window`, не `window_max`:
    /// потолок заново зарабатывается тирингом, иначе один быстрый ресурс
    /// навсегда снимал бы предохранитель с последующих.
    last_incoming_window: Option<usize>,
}

impl ResourceLinkState {
    /// Новое состояние поверх установленного Link session key.
    pub fn new(derived_key: impl Into<Zeroizing<[u8; 64]>>) -> Self {
        Self {
            derived_key: derived_key.into(),
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
            echoes: HashMap::new(),
            proof_knocks: MAX_PROOF_KNOCKS,
            rtt: None,
            last_incoming_window: None,
        }
    }

    /// PKT-F1: потолок стуков по proof'у (см. [`Self::proof_knocks`]).
    /// `0` выключает механизм целиком — это и есть контрфакт-рука замера.
    pub fn set_proof_knocks(&mut self, knocks: u32) {
        self.proof_knocks = knocks;
    }

    /// RNS-C2-S3b: обновить измеренный link-RTT (драйвер зовёт из
    /// `link_registry.rtt(link_id)`). Влияет на таймауты ВНОВЬ создаваемых
    /// sender/receiver (уже идущие transfer'ы держат свой таймаут).
    pub fn set_rtt(&mut self, rtt: Option<f64>) {
        self.rtt = rtt;
    }

    /// Начать отправку `data` как Resource. Возвращает
    /// `(resource_hash, RESOURCE_ADV payload)` — caller Token-шифрует
    /// и шлёт `context=RESOURCE_ADV`. `random`-провайдер = caller
    /// (min_identity RNG в проде; детерминизм в тестах). Collision →
    /// caller повторяет с новым `resource_random` (retry≤2, advisor).
    pub fn start_send(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<(Vec<u8>, OutPacket), String> {
        // P2 (roadmap §4.3): условное bz2 по RNS-семантике (жмём только
        // если выгодно). Byte-compatible — приёмник уже декомпрессит по
        // флагу `c`; hash считается над сырым `data` на обеих сторонах.
        let (stream, compressed) = min_resource::compress::auto_compress(data);
        self.start_send_stream(data, &stream, compressed, prefix_random, resource_random)
    }

    /// `LINK-PQ-UPGRADE` (§3.2 item 3, revision 4): send `data` as it is, with
    /// the compression bit clear. The upgrade messages M1–M3 go this way: the
    /// receiving gate admits only an advertisement whose `t` is the formula of
    /// an uncompressed stream, and `auto_compress` wins on some of them (a lone
    /// ML-DSA signature compressed in 42 of 300 of the refuter's runs).
    pub fn start_send_uncompressed(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<(Vec<u8>, OutPacket), String> {
        self.start_send_stream(data, data, false, prefix_random, resource_random)
    }

    fn start_send_stream(
        &mut self,
        data: &[u8],
        stream: &[u8],
        compressed: bool,
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<(Vec<u8>, OutPacket), String> {
        // The stream key's nonce is the resource hash, which the sender
        // computes from the same `data` and `resource_random` inside `new`.
        let stream_nonce = min_resource::hash::resource_hash(data, resource_random);
        let (mut sender, adv) = ResourceSender::new(
            data,   // original (для resource_hash — над сырым)
            stream, // payload_stream: bz2 либо raw
            compressed,
            prefix_random,
            resource_random,
            SDU,
            None,
            |p| {
                let mut stream = p.to_vec();
                min_crypto::xor_resource_stream(&self.derived_key, &stream_nonce, &mut stream);
                stream
            },
        )
        .map_err(|e: SenderError| e.to_string())?;
        debug_assert_eq!(
            adv.h, stream_nonce,
            "the stream nonce is the advertised hash"
        );
        // RNS-C2-S3b: part-rtx-таймаут из измеренного link-RTT (fallback default).
        sender.set_part_rtx_timeout(min_resource::consts::part_rtx_timeout_for_rtt(self.rtt));
        // PKT-F1: политика стуков по proof'у — из конфига узла.
        sender.set_proof_knock_cap(self.proof_knocks);
        let rhash = adv.h.clone();
        let adv_payload = adv.pack(0);
        self.outgoing.insert(rhash.clone(), sender);
        Ok((rhash, (RESOURCE_ADV_CONTEXT, adv_payload)))
    }

    /// Маршрутизация входящего RESOURCE-пакета (plaintext уже
    /// расшифрован Link-Token caller'ом, как `handlers.rs`).
    /// `now` — абсолютное время, с. Явным аргументом, а не полем состояния:
    /// раунд окна на быстром линке короче тика драйвера, и неявные часы
    /// округляли бы его скорость до мусора (см. `ResourceReceiver::on_part_at`).
    pub fn route(&mut self, context: u8, plain: &[u8], now: f64) -> RouterOut {
        let mut out = RouterOut::default();
        match context {
            RESOURCE_ADV_CONTEXT => self.on_advertisement(plain, &mut out, now),
            RESOURCE_REQ_CONTEXT => self.on_request(plain, &mut out),
            RESOURCE_CONTEXT => self.on_part(plain, &mut out, now),
            RESOURCE_HMU_CONTEXT => self.on_hmu(plain, &mut out, now),
            RESOURCE_PRF_CONTEXT => self.on_proof(plain, &mut out),
            // PKT-F8: ICL и RCL — РАЗНЫЕ пути, а не синонимы «отмены»
            // (`Link.py:1131-1147`): ICL отменяет ВХОДЯЩИЙ Resource,
            // RCL отвергает ИСХОДЯЩИЙ и обязан быть слышен приложению.
            RESOURCE_ICL_CONTEXT => self.on_incoming_cancel(plain),
            RESOURCE_RCL_CONTEXT => self.on_outgoing_rejected(plain, &mut out),
            _ => {}
        }
        out
    }

    fn on_advertisement(&mut self, plain: &[u8], out: &mut RouterOut, now: f64) {
        let Ok(adv) = ResourceAdvertisement::unpack(plain) else {
            return;
        };
        let rhash = adv.h.clone();
        if self.incoming.contains_key(&rhash) {
            return; // уже принимаем (RNS: ignore dup adv)
        }
        // `RES-INCOMING-UNCAPPED`: потолки Link'а — ДО `accept`, потому что
        // `accept` и есть то место, где выделяются буферы под ещё не пришедшие
        // байты.
        //
        // Отказ говорится вслух `RESOURCE_RCL`'ом, а не молчанием. Путь не
        // новый — им же приёмник отвергает передачу, сдавшуюся по
        // retry-timeout (`tick`), — и отправитель узнаёт об отказе сразу,
        // вместо того чтобы выяснять его ретрансмитами. Усиления здесь нет:
        // RCL короче объявления, на которое отвечает.
        if self.incoming.len() >= MAX_INCOMING_RESOURCES {
            out.refused_sessions += 1;
            out.sends.push((RESOURCE_RCL_CONTEXT, rhash));
            return;
        }
        if self.incoming_declared_bytes() + adv.t as usize > MAX_INCOMING_BYTES {
            out.refused_bytes += 1;
            out.sends.push((RESOURCE_RCL_CONTEXT, rhash));
            return;
        }
        let Ok(mut rx) = ResourceReceiver::accept(&adv, SDU) else {
            out.refused_oversize += 1;
            out.sends.push((RESOURCE_RCL_CONTEXT, rhash));
            return;
        };
        // RNS-C2-S3b: part-rtx-таймаут из измеренного link-RTT (fallback default).
        rx.set_part_rtx_timeout(min_resource::consts::part_rtx_timeout_for_rtt(self.rtt));
        // `RES-WARM-WINDOW` (`Resource.py:216-219`): тёплый старт окна.
        if let Some(w) = self.last_incoming_window {
            rx.set_start_window(w);
        }
        out.accepted += 1;
        self.incoming.insert(rhash.clone(), rx);
        // первый REQ
        if let Some(req) = self.incoming.get_mut(&rhash).unwrap().take_request_at(now) {
            out.sends.push((RESOURCE_REQ_CONTEXT, req));
        }
    }

    fn on_request(&mut self, plain: &[u8], out: &mut RouterOut) {
        let Ok(req) = unpack_resource_req(plain) else {
            return;
        };
        let Some(sender) = self.outgoing.get_mut(&req.hash) else {
            return;
        };
        let act = sender.on_request(&req);
        for p in act.parts {
            out.sends.push((RESOURCE_CONTEXT, p));
        }
        if let Some(hmu) = act.hmu {
            out.sends.push((RESOURCE_HMU_CONTEXT, hmu));
        }
        // MSGR-ATTACH-progress: каждый REQ батчем продвигает sent_parts.
        out.outgoing_progress = Some((req.hash.clone(), sender.progress() as f32));
    }

    fn on_part(&mut self, part: &[u8], out: &mut RouterOut, now: f64) {
        // `INBOUND-MTU-UNENFORCED`. Приёмник кладёт `part_data` в слот, ни с
        // чем не сверяя длину: `sdu` участвует только в `accept()` при
        // расчёте `total_parts` и на приёмнике не хранится вовсе
        // (`self.sdu` — 0 вхождений в `min-resource/src/receiver.rs`).
        // Сверять там не с чем, а здесь есть с чем: демультиплексор сам
        // завёл КАЖДЫЙ свой приёмник через `accept(&adv, SDU)` с этой же
        // константой, поэтому один потолок точен для всех.
        //
        // Замер до правки (`tests/inbound_part_exceeds_sdu.rs`): 73 part'а по
        // 61 440 Б занимают 73 слота при объявленных 30 636 Б — **×146.4**.
        // Глобальный бюджет этот разрыв не зажимает по построению: он
        // номинирован в ОБЪЯВЛЕННЫХ байтах (`incoming_declared_bytes() +
        // adv.t`), а память расходуется на ДОСТАВЛЕННЫЕ.
        //
        // Потолок здесь — НЕ протокольный MTU 500 Б: кадр законно бывает
        // куда больше (`MAX_PENDING_FRAME` = 64 КиБ), и зажать его убило бы
        // preauth-фрагменты и Resource заодно.
        if part.len() > SDU {
            out.refused_part_len += 1;
            tracing::warn!(
                len = part.len(),
                sdu = SDU,
                "resource part длиннее SDU — дроп (INBOUND-MTU-UNENFORCED)"
            );
            return;
        }
        // Демультиплексор: part не несёт resource-hash. Скармливаем
        // приёмникам; владелец = тот, чей `on_part` вернул НЕ `NoMatch`
        // (map_hash с ЕГО random_hash совпал). Раньше владелец выводился из
        // побочного роста `progress()` — латентно-хрупко (matched-part без
        // роста progress ложно считался бы чужим). Теперь ownership читается
        // из явного match-сигнала `PartOutcome`; `progress()` берётся только
        // для UI-тика после установленного совпадения.
        // Реакция — ПО `outcome` (как R3-драйвер), НЕ на каждый part:
        //   ReadyToAssemble → assemble+proof; NeedRequest (окно
        //   выбрано, outstanding==0) → следующий REQ; InFlight → ждём
        //   остаток окна (иначе REQ-флуд + повторные параллельные
        //   запросы тех же part'ов).
        let mut owner: Option<(Vec<u8>, PartOutcome)> = None;
        for (rh, rx) in self.incoming.iter_mut() {
            let outcome = rx.on_part_at(part, now);
            if outcome != PartOutcome::NoMatch {
                // MSGR-ATTACH-progress-rx: тик прогресса (rhash, [0.0..1.0]).
                // UI рисует placeholder per-rhash, удаляет на LxmfReceived
                // (completed_lxmf через completion-arm).
                out.incoming_progress = Some((rh.clone(), rx.progress() as f32));
                owner = Some((rh.clone(), outcome));
                break;
            }
        }
        let Some((rh, outcome)) = owner else {
            // PKT-F1: живого приёмника нет — но это может быть «стук» по уже
            // собранному ресурсу (отправитель не увидел нашего proof'а).
            // Отвечаем повтором proof'а из TIME_WAIT-следа. Промах по чужому
            // part'у остаётся тем же no-op, что и раньше.
            if let Some(echo) = self.echoes.values().find(|e| e.matches(part)) {
                out.sends
                    .push((RESOURCE_PRF_CONTEXT, echo.proof_payload().to_vec()));
                out.proof_echo = true;
            }
            return;
        };
        match outcome {
            PartOutcome::ReadyToAssemble => {
                let dk = &self.derived_key;
                let rx = self.incoming.get_mut(&rh).unwrap();
                let res = rx.assemble(|s| {
                    // A hash of another width cannot be a nonce: corrupt.
                    let nonce_src: &[u8; 32] = rh.as_slice().try_into().ok()?;
                    let mut stream = s.to_vec();
                    min_crypto::xor_resource_stream(dk, nonce_src, &mut stream);
                    Some(stream)
                });
                match res {
                    Ok(AssembleOutcome::Complete(a)) => {
                        out.sends
                            .push((RESOURCE_PRF_CONTEXT, a.proof_payload.clone()));
                        out.completed = Some((rh.clone(), a.data));
                        // `RES-WARM-WINDOW` (`Link.py:1284`): запомнить окно
                        // ЗАВЕРШЁННОГО приёма — следующий стартует с него.
                        self.last_incoming_window = Some(
                            self.incoming
                                .get(&rh)
                                .expect("owner just matched")
                                .window()
                                .0,
                        );
                        // PKT-F1: приёмник переезжает в TIME_WAIT-след. Буфер
                        // part'ов при этом уходит — след стоит десятки байт.
                        let rx = self.incoming.remove(&rh).expect("owner just matched");
                        if self.proof_knocks > 0 {
                            if let Some(echo) = rx.into_proof_echo(a.proof_payload) {
                                self.echoes.insert(rh.clone(), echo);
                            }
                        }
                    }
                    Ok(AssembleOutcome::Corrupt) | Err(_) => {
                        // `RES-CORRUPT-NO-RCL`: приёмник просто исчезал, а
                        // отправитель ждал полный бюджет ретрансмитов —
                        // передача, которая уже никогда не сойдётся, держала
                        // линк занятым до самого конца. Отказ обязан ехать
                        // назад: `RESOURCE_RCL` — тот же путь, которым
                        // получатель сдаётся у RNS (`Resource._rejected()`),
                        // и на той стороне он уже разобран `on_outgoing_rejected`.
                        out.sends.push((RESOURCE_RCL_CONTEXT, rh.clone()));
                        self.incoming.remove(&rh);
                    }
                }
            }
            PartOutcome::NeedRequest => {
                if let Some(req) = self.incoming.get_mut(&rh).unwrap().take_request_at(now) {
                    out.sends.push((RESOURCE_REQ_CONTEXT, req));
                    out.window_requests += 1;
                }
            }
            PartOutcome::InFlight => {}
            // owner выставляется только при outcome != NoMatch (см. фильтр
            // выше) ⇒ сюда не доходит; арм для exhaustiveness.
            PartOutcome::NoMatch => {}
        }
    }

    fn on_hmu(&mut self, plain: &[u8], out: &mut RouterOut, now: f64) {
        let Ok((hash, seg, hm)) = unpack_resource_hmu(plain) else {
            return;
        };
        let Some(rx) = self.incoming.get_mut(&hash) else {
            return;
        };
        rx.on_hashmap_update(seg, &hm);
        if let Some(req) = rx.take_request_at(now) {
            out.sends.push((RESOURCE_REQ_CONTEXT, req));
            // `PKT-F20`: continuation после HMU — тоже ход приёма, а не
            // простой: карта хешей продвинулась, значит передача жива.
            out.window_requests += 1;
        }
    }

    fn on_proof(&mut self, plain: &[u8], out: &mut RouterOut) {
        if plain.len() < RESOURCE_HASH_LEN {
            return;
        }
        let hash = plain[..RESOURCE_HASH_LEN].to_vec();
        if let Some(sender) = self.outgoing.get_mut(&hash) {
            if sender.on_proof(plain) {
                out.delivered = Some(hash.clone());
                self.outgoing.remove(&hash);
            }
        }
    }

    /// `RESOURCE_ICL`: отправитель снял СВОЮ передачу ⇒ роняем приёмник.
    /// Зеркало `Link.py:1131-1138` — цикл там идёт по `incoming_resources`
    /// и только по ним. Исходящих не касается: у нас для этого RCL.
    fn on_incoming_cancel(&mut self, plain: &[u8]) {
        if plain.len() >= RESOURCE_HASH_LEN {
            let h = plain[..RESOURCE_HASH_LEN].to_vec();
            self.incoming.remove(&h);
        }
    }

    /// `RESOURCE_RCL`: получатель сдался на НАШЕЙ передаче ⇒ роняем
    /// отправителя И сообщаем наверх. Зеркало `Link.py:1140-1147` →
    /// `Resource._rejected()`.
    ///
    /// Сигнал наверх — суть правки (PKT-F8). Снятый отправитель больше не
    /// доживёт до `TxTick::Failed`, поэтому без него единственным путём
    /// передачи в «не доставлено» оставалась смерть Link'а по `STALE_TIME`
    /// (720 с), а при живом keepalive — вообще никакого.
    ///
    /// Флаг ставим, только если такой отправитель у нас был: RCL на чужой
    /// hash — это не наш провал, и выдумывать его в UI нечестно.
    fn on_outgoing_rejected(&mut self, plain: &[u8], out: &mut RouterOut) {
        if plain.len() >= RESOURCE_HASH_LEN {
            let h = plain[..RESOURCE_HASH_LEN].to_vec();
            if self.outgoing.remove(&h).is_some() {
                out.rejected = Some(h);
            }
        }
    }

    /// `(принято, всего)` part'ов по всем ВХОДЯЩИМ Resource'ам этого Link'а.
    ///
    /// Нужен замеру брошенных передач: снаружи (`node_loop`) виден только
    /// `link_id`, а состояние приёма живёт здесь. Суммируем, потому что поверх
    /// одного Link'а Resource'ов может быть несколько (демультиплексор по
    /// `RES-INCOMING-UNCAPPED`: сколько входящих Resource'ов сейчас живо.
    ///
    /// Нужен как ПОЛОЖИТЕЛЬНЫЙ различитель. Считать принятые «по отсутствию
    /// отказа» нельзя: пакет, не прошедший внешний Link-слой, отказа тоже не
    /// даёт, и молчание читалось бы как приём (ровно на этом первая версия
    /// руки насчитала 149 принятых из 149).
    pub fn incoming_count(&self) -> usize {
        self.incoming.len()
    }

    /// Whether the receiver of `hash` is alive.
    fn has_incoming(&self, hash: &[u8]) -> bool {
        self.incoming.contains_key(hash)
    }

    /// `RES-INCOMING-UNCAPPED`: сколько байт суммарно ОБЪЯВЛЕНО живыми
    /// входящими Resource'ами.
    ///
    /// Обходом, а не полем-счётчиком: приёмники удаляются из карты в четырёх
    /// разных местах (сборка, отмена, срок годности, ICL), и поле разошлось бы
    /// с картой на первом же из них, которое кто-нибудь добавит пятым.
    pub fn incoming_declared_bytes(&self) -> usize {
        self.incoming.values().map(|rx| rx.declared_size()).sum()
    }

    /// resource-hash); у подтяжки бандла он ровно один.
    pub fn incoming_parts(&self) -> (usize, usize) {
        self.incoming
            .values()
            .map(|rx| rx.parts())
            .fold((0, 0), |(a, b), (c, d)| (a + c, b + d))
    }

    /// Driver-петля retry/timeout по всем Resource-сессиям Link'а.
    /// node_loop зовёт периодически (`watchdog_tick`, 1 с) с `now`
    /// (абсолют, с). Тикает каждый receiver/sender:
    ///   * receiver `Request` → пере-REQ (восстановление потерянных part'ов);
    ///   * receiver `Failed` → `RESOURCE_RCL`(hash) + drop приёмника;
    ///   * sender `Failed` → `RESOURCE_ICL`(hash) + drop + сигнал caller'у
    ///     (для emit `SendStatus::Failed`).
    ///
    /// Пакеты — plaintext (caller Token-шифрует, как `route`).
    pub fn tick(&mut self, now: f64) -> ResourceTick {
        let mut out = ResourceTick::default();

        let mut drop_rx: Vec<Vec<u8>> = Vec::new();
        for (rh, rx) in self.incoming.iter_mut() {
            match rx.tick(now) {
                RxTick::Idle => {}
                RxTick::Request(req) => {
                    out.sends.push((RESOURCE_REQ_CONTEXT, req));
                    out.timeout_requests += 1;
                }
                RxTick::Failed => {
                    out.sends.push((RESOURCE_RCL_CONTEXT, rh.clone()));
                    out.gave_up += 1;
                    drop_rx.push(rh.clone());
                }
            }
        }
        for rh in drop_rx {
            self.incoming.remove(&rh);
        }

        // PKT-F1: TIME_WAIT следов собранных Resource'ов. Истёк — стучать уже
        // некому и незачем: отправитель к этому моменту либо получил proof,
        // либо исчерпал стуки.
        self.echoes.retain(|_, echo| !echo.tick(now));

        let mut drop_tx: Vec<Vec<u8>> = Vec::new();
        // PKT-F1: политику перечитываем на КАЖДОМ тике, а не только при
        // `start_send`. Отправитель рождается раньше, чем драйвер успевает
        // сказать конфиг (контекст создаётся и тут же шлёт ADV), и захваченный
        // при рождении потолок оказался бы дефолтным — контрфакт-рука тогда
        // течёт: замер «выключено» ловил стуки.
        let knock_cap = self.proof_knocks;
        for (rh, tx) in self.outgoing.iter_mut() {
            tx.set_proof_knock_cap(knock_cap);
            match tx.tick(now) {
                TxTick::Idle => {}
                // PKT-F1: стук по молчащему proof'у — повтор последнего part'а.
                TxTick::KnockProof(part) => {
                    out.sends.push((RESOURCE_CONTEXT, part));
                    out.proof_knocks += 1;
                }
                // SIM-FIND-13-S3: ADV, похоже, не дошёл — повторяем его.
                // Сегментный индекс тот же `0`, что и при первой отправке
                // (scope R3 — один сегмент), иначе получатель принял бы повтор
                // за другой сегмент.
                TxTick::Readvertise => {
                    out.sends
                        .push((RESOURCE_ADV_CONTEXT, tx.advertisement().pack(0)));
                    out.readvertised += 1;
                }
                TxTick::Failed => {
                    out.sends.push((RESOURCE_ICL_CONTEXT, rh.clone()));
                    out.failed_outgoing.push(rh.clone());
                    drop_tx.push(rh.clone());
                }
            }
        }
        for rh in drop_tx {
            self.outgoing.remove(&rh);
        }

        out
    }
}

/// Исход `ResourceLinkState::tick` (plaintext-пакеты + провалы).
#[derive(Debug, Default)]
pub struct ResourceTick {
    /// Пакеты к отправке (REQ/RCL/ICL, plaintext), в порядке.
    pub sends: Vec<OutPacket>,
    /// resource-hash'и исходящих Resource, провалившихся по retry-timeout.
    pub failed_outgoing: Vec<Vec<u8>>,
    /// PKT-F1: сколько стуков по молчащему proof'у ушло этим тиком (метрика:
    /// ровно столько раз потерялся `RESOURCE_PRF`).
    pub proof_knocks: u64,
    /// `PKT-F20`: REQ, отправленные ПО ТАЙМАУТУ — приём простоял целое окно
    /// `part_rtx_timeout` без единой новой части. Пара к
    /// [`RouterOut::window_requests`]; см. там разбор, зачем разделять.
    pub timeout_requests: u64,
    /// `PKT-F20`: сколько ВХОДЯЩИХ Resource'ов сдалось этим тиком
    /// (`MAX_RETRIES` окон молчания ⇒ `RESOURCE_RCL` + сброс всех принятых
    /// частей). Каждый такой отказ на той стороне убивает отправителя, и тело
    /// поедет заново новым Resource'ом — resume нет ни у нас, ни в RNS.
    pub gave_up: u64,
    /// `PKT-F20`: повторы ADV (`TxTick::Readvertise`). Вместе со счётчиком
    /// начатых передач раскладывает `resource_adv` на проводе без остатка.
    pub readvertised: u64,
}

/// R4b-integ: является ли `context` одним из RESOURCE-контекстов
/// (0x01–0x07). Используется node_loop'ом для peek'а ДО decrypt'а:
/// RESOURCE-пакет на live Link → `ResourceLinkContext`, иначе —
/// нетронутый `handle_incoming_link_data` (keepalive/linkclose/none).
/// Контексты непрерывны и не пересекаются с `CONTEXT_KEEPALIVE`
/// (0xFA)/`CONTEXT_LINKCLOSE` (0xFC)/`CONTEXT_NONE` (0x00).
pub fn is_resource_context(context: u8) -> bool {
    (RESOURCE_CONTEXT..=RESOURCE_RCL_CONTEXT).contains(&context)
}

/// Что node_loop должен сделать после маршрутизации RESOURCE-пакета
/// поверх живого Link. `sends` УЖЕ Link-Token-зашифрованы (caller лишь
/// оборачивает `DataPacket::new_for_link(link_id, payload, ctx)`).
#[derive(Debug, Default)]
pub struct ResourceRouteOutcome {
    /// Пакеты к отправке (ctx, Link-encrypted payload), в порядке.
    pub sends: Vec<OutPacket>,
    /// Входящий Resource собран: raw signed-LXMF байты. Caller:
    /// `min_lxmf::parse` + verify (как `handle_incoming_data`).
    pub completed_lxmf: Option<Vec<u8>>,
    /// MSGR-ATTACH-progress receiver-bar: `rhash` собранного Resource'а
    /// (hex). Caller прокидывает в `NodeEvent::LxmfReceived.resource_
    /// rhash_hex`, чтобы Android матчил с `ResourceReceiveProgress`-event'ом
    /// (он именует прогресс тем же `rhash_hex`). `Some` ⇒ Resource path
    /// (крупное вложение); пара с `completed_lxmf=Some`.
    pub completed_rhash_hex: Option<String>,
    /// Исходящий Resource подтверждён proof'ом: `(send_id, outbox_id)`
    /// для emit `SendStatus::Delivered` + `outbox_mark_delivered`.
    pub delivered: Option<(String, i64)>,
    /// PQ-BODY-1 **P2-A.2**: исходящий propagation-delivery Resource подтверждён
    /// proof'ом получателя — `transient_id` store-записи для **delete-on-proof**.
    /// Отдельный канал от `delivered` (у delivery нет outbox-строки; удаляем
    /// хранимый конверт, а не помечаем outbox доставленным).
    pub delivered_delivery: Option<Vec<u8>>,
    /// `GROUP-META-RESOURCE-UNTRACKED`: a watched send was proved by its
    /// receiver — the token it was started with.
    pub delivered_watched: Option<[u8; WATCH_TOKEN_LEN]>,
    /// PKT-F8: получатель отверг исходящий Resource (`RESOURCE_RCL`) —
    /// `(send_id, outbox_id)` для того же `fail_upload_attempt`, которым
    /// уже обрабатывается провал по таймауту (`ResourceContextTick::failed`).
    /// `None` у delivery-передач: у них нет outbox-строки, конверт ждёт
    /// следующего announce (как и при teardown Link'а).
    pub rejected: Option<(String, i64)>,
    /// MSGR-ATTACH-progress: `(send_id, progress [0.0..1.0])` если
    /// данный пакет продвинул отправку. None — прогресс не изменился.
    /// Маппинг rhash→send_id через `outgoing_ids` (single source).
    pub progress: Option<(String, f32)>,
    /// MSGR-ATTACH-progress-rx: `(rhash_hex, progress [0.0..1.0])` если
    /// этот пакет продвинул приём. У receiver'а нет send_id (его присвоил
    /// отправитель); UI использует rhash_hex как ключ placeholder'а.
    pub incoming_progress: Option<(String, f32)>,
    /// PKT-F1: ответили повторным proof'ом из TIME_WAIT-следа (метрика).
    pub proof_echo: bool,
    /// `PKT-F20`: REQ по ходу приёма (см. [`RouterOut::window_requests`]).
    pub window_requests: u64,
    /// `PKT-F20`: пришедший `RESOURCE_RCL` убил НАШ исходящий Resource.
    ///
    /// Отдельно от [`Self::rejected`], который несёт `(send_id, outbox_id)` и
    /// потому пуст у delivery- и untracked-передач (у них нет outbox-строки).
    /// Для метрики перезапусков важен сам факт смерти передачи, а не то,
    /// нашлась ли к ней строка очереди, — иначе счётчик показывал бы ноль там,
    /// где передача всё-таки поедет заново.
    pub rejected_any: bool,
    /// `RES-INCOMING-UNCAPPED`: отказы принять входящий Resource, по причинам
    /// (см. одноимённые поля [`RouterOut`]).
    pub refused_oversize: u64,
    pub refused_sessions: u64,
    pub refused_bytes: u64,
    /// `LINK-BUDGET-PRODUCT`: см. [`RouterOut::accepted`].
    pub accepted: u64,
    /// `LINK-BUDGET-PRODUCT`: отказы по ГЛОБАЛЬНОМУ бюджету узла. Отдельно от
    /// `refused_bytes` (per-Link) намеренно: «бюджет этого Link'а исчерпан»
    /// ждёт, «бюджет узла исчерпан» означает нагрузку или нападение — лечатся
    /// разным. Ставится в узловой обёртке, не в sans-io `route`.
    pub refused_global: u64,
    /// `LINK-PQ-UPGRADE`: the packet opened under this context's key. Its
    /// absence on an upgraded Link is `link_pq_unopened_after_switch`.
    pub opened: bool,
    /// `LINK-PQ-UPGRADE` (§3.6 I2): Resource packets the upgrade quarantine
    /// dropped — not the expected advertisement, a second one, a packet of
    /// another transfer, or an assembled payload of the wrong length.
    pub quarantine_drops: u64,
    /// `LINK-PQ-UPGRADE`: the admitted upgrade transfer assembled to its exact
    /// length. Never reported as `completed_lxmf`.
    pub upgrade_message: Option<Vec<u8>>,
    /// `LINK-PQ-UPGRADE` (§6.2): the admitted upgrade transfer's receiver is
    /// gone without a payload (corrupt assembly or the sender's cancel):
    /// `Failed{resource_rx}`.
    pub upgrade_rx_failed: bool,
}

/// R4b-integ production-обёртка над proven [`ResourceLinkState`]:
/// (1) владеет Link-layer Token-crypt'ом (node_loop остаётся
/// transport-only); (2) привязывает исходящий resource-hash к
/// `(send_id, outbox_id)` — без неё нечем emit'ить `Delivered` на
/// Resource-proof. `ResourceLinkState` НЕ тронут (resource_e2e.rs
/// proven, surgical).
pub struct ResourceLinkContext {
    state: ResourceLinkState,
    /// resource_hash → (send_id, outbox_id) для исходящих Resource.
    outgoing_ids: HashMap<Vec<u8>, (String, i64)>,
    /// P2-A.2: resource_hash → propagation `transient_id` для исходящих
    /// **delivery** Resource (нода → получатель). Отдельно от `outgoing_ids`
    /// (у delivery нет outbox); delete-on-proof, teardown НЕ эмитит Failed.
    outgoing_delivery: HashMap<Vec<u8>, Vec<u8>>,
    /// `GROUP-META-RESOURCE-UNTRACKED`: resource_hash → the token of a send
    /// whose proof the caller waits for ([`Self::start_send_watched`]).
    outgoing_watched: HashMap<Vec<u8>, [u8; WATCH_TOKEN_LEN]>,
    /// S4: link_id для AAD внешнего Link-слоя.
    link_id: [u8; 16],
    /// S4: наша роль в Link — `tx_dir`/`rx_dir` AAD (anti-reflection).
    role: crate::events::LinkRole,
    /// Отложенные старты под [`serialize_outgoing_measurement`] — ждут,
    /// пока `state.outgoing` опустеет. Дренаж — в [`Self::tick`].
    /// `STAGE-OVERTAKEN-BY-BODY`: here also wait the sends that came while a
    /// handshake stage was in flight; they start once none is left.
    outgoing_pending: VecDeque<PendingOutgoing>,
    /// `STAGE-OVERTAKEN-BY-BODY`: resource hashes of the handshake stages
    /// sent on this Link ([`Self::start_send_stage`]). Pruned against
    /// `state.outgoing`, so a finished or failed stage needs no removal.
    outgoing_stages: std::collections::HashSet<Vec<u8>>,
    /// `LINK-PQ-UPGRADE`: set while the Link upgrades (§3.6 I2); `None` on
    /// every other Link, where the context behaves as before.
    upgrade_gate: Option<UpgradeGate>,
}

/// `LINK-PQ-UPGRADE` §3.2 item 3 and §3.6 I2: the Resource half of the
/// quarantine. While a Link upgrades it carries exactly one upgrade transfer
/// in each direction, and every Resource packet has to belong to one of them.
#[derive(Debug, Default)]
struct UpgradeGate {
    /// Lengths an advertisement may have in the current state; empty means
    /// no advertisement is expected (I in `AwaitAck`).
    expected: Vec<usize>,
    /// The advertisement admitted in the current state. Its presence is "the
    /// first ADV in this state was seen".
    incoming: Option<GatedIncoming>,
    /// The upgrade messages this side sent on this Link, by resource hash.
    /// All of them, not only the current one: a late proof or request for
    /// M1 after M3 has left is still an upgrade transfer's packet.
    outgoing: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct GatedIncoming {
    hash: Vec<u8>,
    /// The length the gate matched; the assembled payload must have it.
    len: usize,
    /// The router accepted the advertisement: a receiver exists (or existed).
    receiving: bool,
    /// Assembled, or its reception already reported as failed.
    done: bool,
}

/// Resource hash a non-part Resource packet refers to, if it has one.
fn referenced_hash(context: u8, plain: &[u8]) -> Option<Vec<u8>> {
    match context {
        RESOURCE_REQ_CONTEXT => unpack_resource_req(plain).ok().map(|req| req.hash),
        RESOURCE_HMU_CONTEXT => unpack_resource_hmu(plain).ok().map(|(hash, _, _)| hash),
        RESOURCE_PRF_CONTEXT | RESOURCE_ICL_CONTEXT | RESOURCE_RCL_CONTEXT => {
            plain.get(..RESOURCE_HASH_LEN).map(<[u8]>::to_vec)
        }
        _ => None,
    }
}

/// `RES-OUTGOING-NOT-SERIALIZED` измерение (temporary, process-wide
/// рычаг, НЕ постоянный API — снять вместе с закрытием бэклог-строки).
///
/// Global (`AtomicBool`), а не поле `ResourceLinkContext`: контекст
/// создаётся в 12 местах `node.rs`, протаскивать флаг через каждый
/// конструктор избыточно для временного измерительного рычага одного
/// прогона симулятора — вызывающая сторона (min-sim сценарий/тест)
/// зовёт [`set_serialize_outgoing_measurement`] один раз до старта
/// node_loop, а не на каждый Link.
///
/// `false` (по умолчанию) — сегодняшнее поведение: несколько исходящих
/// Resource на одном Link параллельно, без изменений.
///
/// `true` — строгая сериализация N=1: пока `state.outgoing` не пуст,
/// следующий `start_send_tracked`/`start_send_delivery`/
/// `start_send_untracked` не стартует сразу, а встаёт в
/// `outgoing_pending` и возвращает `Ok(None)`; [`ResourceLinkContext::tick`]
/// стартует следующий отложенный, когда `outgoing` освобождается (proof/
/// ICL/timeout) — с задержкой до одного периода тика, дренаж только там.
static SERIALIZE_OUTGOING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// См. [`SERIALIZE_OUTGOING`].
pub fn set_serialize_outgoing_measurement(on: bool) {
    SERIALIZE_OUTGOING.store(on, std::sync::atomic::Ordering::Relaxed);
}

fn serialize_outgoing_measurement() -> bool {
    SERIALIZE_OUTGOING.load(std::sync::atomic::Ordering::Relaxed)
}

/// Один отложенный `start_send_*` под `serialize_outgoing`
/// (`RES-OUTGOING-NOT-SERIALIZED`, измерение). Хранит ровно те аргументы,
/// которых не хватает [`ResourceLinkState::start_send`], чтобы потом
/// восстановить привязку (`outgoing_ids`/`outgoing_delivery`/ничего).
enum PendingOutgoing {
    Tracked {
        data: Vec<u8>,
        prefix_random: Vec<u8>,
        resource_random: Vec<u8>,
        send_id: String,
        outbox_id: i64,
    },
    Delivery {
        data: Vec<u8>,
        prefix_random: Vec<u8>,
        resource_random: Vec<u8>,
        transient_id: Vec<u8>,
    },
    Untracked {
        data: Vec<u8>,
        prefix_random: Vec<u8>,
        resource_random: Vec<u8>,
        /// Sent by [`ResourceLinkContext::start_send_stage`].
        stage: bool,
        /// Sent by [`ResourceLinkContext::start_send_watched`].
        watch: Option<[u8; WATCH_TOKEN_LEN]>,
    },
}

/// Length of the token a watched send is proved by: the proof registry keys
/// it as it keys a packet hash.
pub const WATCH_TOKEN_LEN: usize = min_identity::TRUNCATED_HASH_LEN;

impl ResourceLinkContext {
    /// Новый контекст поверх установленного Link session key. `link_id`+`role`
    /// — для XChaCha20-Poly1305 AAD внешнего Link-слоя (WIRE-CRYPTO-2 S4).
    pub fn new(
        derived_key: impl Into<Zeroizing<[u8; 64]>>,
        link_id: [u8; 16],
        role: crate::events::LinkRole,
    ) -> Self {
        Self {
            state: ResourceLinkState::new(derived_key),
            outgoing_ids: HashMap::new(),
            outgoing_delivery: HashMap::new(),
            outgoing_watched: HashMap::new(),
            link_id,
            role,
            outgoing_pending: VecDeque::new(),
            outgoing_stages: std::collections::HashSet::new(),
            upgrade_gate: None,
        }
    }

    /// `STAGE-OVERTAKEN-BY-BODY`: whether a handshake stage is still in flight
    /// on this Link.
    fn stage_in_flight(&mut self) -> bool {
        let live = &self.state.outgoing;
        self.outgoing_stages.retain(|h| live.contains_key(h));
        !self.outgoing_stages.is_empty()
    }

    /// Start one deferred transfer and register it the way its direct start
    /// would have. Returns the plaintext `RESOURCE_ADV`.
    fn start_pending(&mut self, pending: PendingOutgoing) -> Result<OutPacket, String> {
        match pending {
            PendingOutgoing::Tracked {
                data,
                prefix_random,
                resource_random,
                send_id,
                outbox_id,
            } => self
                .state
                .start_send(&data, &prefix_random, &resource_random)
                .map(|(rhash, adv)| {
                    self.outgoing_ids.insert(rhash, (send_id, outbox_id));
                    adv
                }),
            PendingOutgoing::Delivery {
                data,
                prefix_random,
                resource_random,
                transient_id,
            } => self
                .state
                .start_send(&data, &prefix_random, &resource_random)
                .map(|(rhash, adv)| {
                    self.outgoing_delivery.insert(rhash, transient_id);
                    adv
                }),
            PendingOutgoing::Untracked {
                data,
                prefix_random,
                resource_random,
                stage,
                watch,
            } => self
                .state
                .start_send(&data, &prefix_random, &resource_random)
                .map(|(rhash, adv)| {
                    if let Some(token) = watch {
                        self.outgoing_watched.insert(rhash.clone(), token);
                    }
                    if stage {
                        self.outgoing_stages.insert(rhash);
                    }
                    adv
                }),
        }
    }

    /// `LINK-PQ-UPGRADE`: enter an upgrade state that expects an advertisement
    /// of one of `expected_lens` (empty: none). The admitted advertisement of
    /// the previous state is forgotten, so "first ADV" restarts; the
    /// outgoing upgrade transfers are kept.
    pub fn set_upgrade_gate(&mut self, expected_lens: Vec<usize>) {
        let gate = self.upgrade_gate.get_or_insert_with(UpgradeGate::default);
        gate.expected = expected_lens;
        gate.incoming = None;
    }

    /// `LINK-PQ-UPGRADE` (§3.2 item 3): send an upgrade message uncompressed
    /// ([`ResourceLinkState::start_send_uncompressed`]) and record it as an
    /// outgoing upgrade transfer. Never deferred by
    /// [`serialize_outgoing_measurement`]: nothing else is in flight on an
    /// upgrading Link, and a deferred upgrade message would only burn its
    /// deadline.
    pub fn start_send_upgrade(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<OutPacket, String> {
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send_uncompressed(data, prefix_random, resource_random)?;
        if let Some(gate) = self.upgrade_gate.as_mut() {
            gate.outgoing.push(rhash);
        }
        Ok((ctx, self.outer_seal(&adv_plain)))
    }

    /// The quarantine verdict on an opened Resource packet (§3.6 I2): `true`
    /// lets it reach the router. Parts pass: a part names no transfer, and one
    /// that belongs to none is a no-op in the router.
    fn upgrade_gate_admits(&mut self, context: u8, plain: &[u8]) -> bool {
        let Some(gate) = self.upgrade_gate.as_mut() else {
            return true;
        };
        match context {
            RESOURCE_CONTEXT => true,
            RESOURCE_ADV_CONTEXT => {
                let Ok(adv) = ResourceAdvertisement::unpack(plain) else {
                    return false;
                };
                if let Some(admitted) = &gate.incoming {
                    // A readvertisement of the admitted transfer is the same
                    // transfer; any other advertisement is a second one.
                    return admitted.hash == adv.h && !admitted.done;
                }
                let shape = min_ratchet::link_upgrade::AdvShape {
                    t: adv.t,
                    d: adv.d,
                    n: adv.n,
                    i: adv.i,
                    l: adv.l,
                    f: adv.f,
                    has_request_id: adv.q.is_some(),
                };
                match min_ratchet::link_upgrade::adv_gate(&shape, &gate.expected) {
                    Ok(len) => {
                        gate.incoming = Some(GatedIncoming {
                            hash: adv.h,
                            len,
                            receiving: false,
                            done: false,
                        });
                        true
                    }
                    Err(reject) => {
                        tracing::debug!(
                            link_id = %hex::encode(self.link_id),
                            %reject,
                            "LINK-PQ-UPGRADE: advertisement is not the expected upgrade message"
                        );
                        false
                    }
                }
            }
            RESOURCE_REQ_CONTEXT | RESOURCE_PRF_CONTEXT | RESOURCE_RCL_CONTEXT => {
                referenced_hash(context, plain).is_some_and(|h| gate.outgoing.contains(&h))
            }
            RESOURCE_HMU_CONTEXT | RESOURCE_ICL_CONTEXT => {
                let hash = referenced_hash(context, plain);
                hash.is_some() && hash.as_deref() == gate.incoming.as_ref().map(|i| &i.hash[..])
            }
            _ => false,
        }
    }

    /// Follow the admitted upgrade transfer's receiver after the router or the
    /// tick ran. `true` once, when a receiver that existed is gone without an
    /// assembled payload: `Failed{resource_rx}` (§6.2).
    fn upgrade_rx_lost(&mut self) -> bool {
        let Some(admitted) = self
            .upgrade_gate
            .as_mut()
            .and_then(|g| g.incoming.as_mut())
            .filter(|i| !i.done)
        else {
            return false;
        };
        if self.state.has_incoming(&admitted.hash) {
            admitted.receiving = true;
            return false;
        }
        if admitted.receiving {
            admitted.done = true;
            return true;
        }
        false
    }

    /// The node's global budget refused an advertisement the gate had just
    /// admitted: nothing was allocated, so a readvertisement may try again.
    fn upgrade_gate_unadmit(&mut self, hash: &[u8]) {
        if let Some(gate) = self.upgrade_gate.as_mut() {
            if gate
                .incoming
                .as_ref()
                .is_some_and(|i| i.hash == hash && !i.receiving)
            {
                gate.incoming = None;
            }
        }
    }

    /// RNS-C2-S3b: прокинуть измеренный link-RTT в состояние (драйвер зовёт из
    /// `link_registry.rtt(link_id)`). Влияет на таймауты новых sender/receiver.
    pub fn set_rtt(&mut self, rtt: Option<f64>) {
        self.state.set_rtt(rtt);
    }

    /// PKT-F1: политика стуков по proof'у из конфига узла
    /// ([`ResourceLinkState::set_proof_knocks`]). Прокидывается там же, где
    /// `set_rtt`, — драйвер зовёт оба перед tick'ом и перед маршрутизацией.
    pub fn set_proof_knocks(&mut self, knocks: u32) {
        self.state.set_proof_knocks(knocks);
    }

    /// S4 внешний Link-слой: XChaCha20-Poly1305 seal исходящего resource-payload
    /// (`flags=0`, не ratchet). `dir` = наш `tx_dir`. Under this layer the
    /// stream stays XORed with the Resource keystream (see the module doc).
    fn outer_seal(&self, plain: &[u8]) -> Vec<u8> {
        min_crypto::seal_link(
            &self.state.derived_key,
            &self.link_id,
            self.role.tx_dir(),
            0,
            plain,
        )
    }

    /// S4 зеркало [`Self::outer_seal`]: open входящего resource-payload.
    /// `dir` = наш `rx_dir` (= tx_dir пира; anti-reflection). `Err` ⇒ caller
    /// отбрасывает пакет (keep-link), как раньше при Token-decrypt-fail.
    fn outer_open(&self, wire: &[u8]) -> Result<Vec<u8>, ()> {
        min_crypto::open_link(
            &self.state.derived_key,
            &self.link_id,
            self.role.rx_dir(),
            wire,
        )
        .map(|(_flags, plain)| plain)
        .map_err(|_| ())
    }

    /// Начать отправку `data` как Resource, привязав к
    /// `(send_id, outbox_id)`. Возвращает `(RESOURCE_ADV, Link-
    /// encrypted ADV)` — caller шлёт `DataPacket::new_for_link`.
    /// `Err` пробрасывается caller'у (collision-retry с новым
    /// `resource_random` ≤ 2, advisor R4a-инвариант).
    pub fn start_send_tracked(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        send_id: String,
        outbox_id: i64,
    ) -> Result<Option<OutPacket>, String> {
        let behind_stage = self.stage_in_flight();
        if behind_stage || (serialize_outgoing_measurement() && !self.state.outgoing.is_empty()) {
            tracing::info!(
                bytes = data.len(),
                kind = "tracked",
                behind_stage,
                "RES-SERIALIZE: outgoing deferred (link busy)"
            );
            self.outgoing_pending.push_back(PendingOutgoing::Tracked {
                data: data.to_vec(),
                prefix_random: prefix_random.to_vec(),
                resource_random: resource_random.to_vec(),
                send_id,
                outbox_id,
            });
            return Ok(None);
        }
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send(data, prefix_random, resource_random)?;
        self.outgoing_ids.insert(rhash, (send_id, outbox_id));
        Ok(Some((ctx, self.outer_seal(&adv_plain))))
    }

    /// P2-A.2: начать отправку офлайн-конверта как **delivery** Resource
    /// (propagation-нода → получатель), привязав к propagation `transient_id`.
    /// По proof получателя [`Self::on_link_packet`] вернёт `delivered_delivery =
    /// Some(transient_id)` → caller удаляет хранимую запись (**delete-on-proof**).
    /// Отдельно от [`Self::start_send_tracked`]: у delivery нет outbox-строки,
    /// поэтому teardown/timeout НЕ эмитит `Failed` (конверт остаётся до
    /// следующего announce получателя).
    pub fn start_send_delivery(
        &mut self,
        envelope: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        transient_id: Vec<u8>,
    ) -> Result<Option<OutPacket>, String> {
        if serialize_outgoing_measurement() && !self.state.outgoing.is_empty() {
            tracing::info!(
                bytes = envelope.len(),
                kind = "delivery",
                "RES-SERIALIZE: outgoing deferred (link busy)"
            );
            self.outgoing_pending.push_back(PendingOutgoing::Delivery {
                data: envelope.to_vec(),
                prefix_random: prefix_random.to_vec(),
                resource_random: resource_random.to_vec(),
                transient_id,
            });
            return Ok(None);
        }
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send(envelope, prefix_random, resource_random)?;
        self.outgoing_delivery.insert(rhash, transient_id);
        Ok(Some((ctx, self.outer_seal(&adv_plain))))
    }

    /// `PKT-F10d` G1: остались ли на этом Link'е незавершённые исходящие
    /// передачи.
    ///
    /// Нужно потому, что у пуша и у синка **разная арность**. Пуш поднимает
    /// свой Link на КАЖДЫЙ конверт, поэтому proof закрывал и передачу, и весь
    /// контекст. Синк отдаёт по одному Link'у сколько попросили, и снос
    /// контекста по первому же proof'у убил бы все остальные передачи вместе
    /// с приёмной половиной. Спрашивать «пусто ли» дешевле, чем заводить
    /// вторую карту контекстов.
    ///
    /// `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND`: входящая половина входит в
    /// ответ наравне с исходящей. Имя метода обещает «передачи», а не
    /// «отправки», и потребитель (`node.rs:6541`) сносит по нему ВЕСЬ
    /// контекст — вместе с приёмником и с занятым им глобальным байт-бюджетом
    /// (`incoming_declared_bytes`). Пока пустой была только исходящая карта,
    /// снос заставал приём на середине: обе карты живут в одном контексте,
    /// поэтому и спрашивать надо обе.
    pub fn has_pending_transfers(&self) -> bool {
        !self.outgoing_ids.is_empty()
            || !self.outgoing_delivery.is_empty()
            || !self.outgoing_watched.is_empty()
            || self.incoming_count() > 0
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): есть ли исходящая передача (любого
    /// рода — tracked/delivery/untracked, всё живёт в `state.outgoing`) прямо
    /// сейчас на этом Link'е. В отличие от [`Self::has_pending_transfers`]
    /// (который untracked-передачи не видит — `outgoing_ids`/
    /// `outgoing_delivery` их не заводят), нужна именно она: гейт
    /// backoff-ретрансмита handshake-стадии в `ticks.rs` — как только
    /// Resource-ADV ушёл, дыры лечит его собственный ARQ, а слепой повтор
    /// плодил бы конкурентные передачи того же груза.
    pub fn has_outgoing(&self) -> bool {
        !self.state.outgoing.is_empty()
    }

    /// `PKT-F10d-G1-SYNC-CAP`: `transient_id` конвертов, которые прямо сейчас
    /// летят по этому Link'у.
    ///
    /// Нужно ноде, чтобы следующая страница `/get`-списка была СЛЕДУЮЩЕЙ.
    /// Хранимую запись сносит только proof (`delete-on-proof`), поэтому сразу
    /// после `want` она ещё в очереди — и список, отсортированный по размеру,
    /// вернул бы те же самые id, а страница не сдвинулась бы никогда.
    /// Отдельного «уже отдано на этом Link'е» заводить не нужно: эта карта
    /// самоочищается — запись уходит по proof'у (там же, где удаляется строка)
    /// либо по смерти Link'а вместе со всем контекстом.
    pub fn delivery_in_flight_ids(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.outgoing_delivery.values().map(|v| v.as_slice())
    }

    /// ANNOUNCE-A3b: отправить Resource, за которым НЕ стоит ни outbox-строка,
    /// ни хранимый конверт — сейчас это ответ с PQ-бандлом. Proof получателя
    /// тогда ничего не завершает: обе карты (`outgoing_ids`/`outgoing_delivery`)
    /// его не знают, поэтому [`Self::on_link_packet`] честно вернёт пустой
    /// исход, а не событие о доставке чужого сообщения. Смерть Link'а такой
    /// transfer тоже не превращает в `Failed` — повторно запросят.
    pub fn start_send_untracked(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(data, prefix_random, resource_random, false, None)
    }

    /// `GROUP-META-RESOURCE-UNTRACKED`: an untracked send whose proof the
    /// caller waits for under `token`: the receiver's proof comes back as
    /// [`ResourceRouteOutcome::delivered_watched`]. A failure says nothing;
    /// the caller judges the silence.
    pub fn start_send_watched(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        token: [u8; WATCH_TOKEN_LEN],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(data, prefix_random, resource_random, false, Some(token))
    }

    /// `STAGE-OVERTAKEN-BY-BODY`: an untracked handshake stage (BUNDLE_REQUEST
    /// / RESPONSE_AND_KP / WELCOME). Every later send on this Link waits
    /// until it is proven or failed: a body that overtook a WELCOME whose
    /// part was lost reached a peer still waiting for it, could not be opened
    /// there, and was proven all the same — lost without a trace.
    pub fn start_send_stage(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
    ) -> Result<Option<OutPacket>, String> {
        self.start_untracked(data, prefix_random, resource_random, true, None)
    }

    fn start_untracked(
        &mut self,
        data: &[u8],
        prefix_random: &[u8],
        resource_random: &[u8],
        stage: bool,
        watch: Option<[u8; WATCH_TOKEN_LEN]>,
    ) -> Result<Option<OutPacket>, String> {
        let behind_stage = !stage && self.stage_in_flight();
        if behind_stage || (serialize_outgoing_measurement() && !self.state.outgoing.is_empty()) {
            tracing::info!(
                bytes = data.len(),
                kind = "untracked",
                behind_stage,
                "RES-SERIALIZE: outgoing deferred (link busy)"
            );
            self.outgoing_pending.push_back(PendingOutgoing::Untracked {
                data: data.to_vec(),
                prefix_random: prefix_random.to_vec(),
                resource_random: resource_random.to_vec(),
                stage,
                watch,
            });
            return Ok(None);
        }
        let (rhash, (ctx, adv_plain)) =
            self.state
                .start_send(data, prefix_random, resource_random)?;
        if let Some(token) = watch {
            self.outgoing_watched.insert(rhash.clone(), token);
        }
        if stage {
            self.outgoing_stages.insert(rhash);
        }
        Ok(Some((ctx, self.outer_seal(&adv_plain))))
    }

    /// Маршрутизация входящего RESOURCE DataPacket-over-Link. Link-
    /// Token-decrypt → proven `ResourceLinkState::route` → Link-Token-
    /// encrypt ответных пакетов. Битый decrypt / неизвестный пакет —
    /// пустой outcome (keep-link, как `handle_incoming_link_data`).
    /// `now` — абсолютное время, с; драйвер подаёт те же часы, что и в
    /// [`Self::tick`]. Без них тарификация раунда окна не работает, а вместе с
    /// ней молчат `WINDOW_MAX_FAST`/`WINDOW_MAX_VERY_SLOW` — потолок остаётся
    /// стартовым навсегда (`PKT-F3`).
    pub fn on_link_packet(
        &mut self,
        context: u8,
        encrypted_token: &[u8],
        now: f64,
    ) -> ResourceRouteOutcome {
        // Делегат с СНЯТЫМ глобальным бюджетом: sans-io тесты per-Link слоя и
        // все не-node-loop сайты видят прежнее поведение без правки.
        self.on_link_packet_budgeted(
            context,
            encrypted_token,
            now,
            &mut crate::resource_budget::GlobalRxBudget::unlimited(),
        )
    }

    /// `LINK-BUDGET-PRODUCT`: [`Self::on_link_packet`] с глобальным потолком.
    ///
    /// Глобальный допуск живёт ЗДЕСЬ, в узловой обёртке, а не в sans-io
    /// [`ResourceLinkState::route`]: `budget` — узловое состояние, и тащить
    /// его в чистый слой (23 сайта, из них 21 в его же тестах) значило бы
    /// сцепить чистый слой с глобалью. Проверка — ПЕРЕД `route`, потому что
    /// `accept` внутри `route` и выделяет буферы; учёт — дельтой
    /// `incoming_declared_bytes()` до/после, что разом покрывает и списание
    /// (accept растит), и возврат (сборка/отмена/таймаут уменьшают), не трогая
    /// четыре sans-io места удаления приёмника.
    pub fn on_link_packet_budgeted(
        &mut self,
        context: u8,
        encrypted_token: &[u8],
        now: f64,
        budget: &mut crate::resource_budget::GlobalRxBudget,
    ) -> ResourceRouteOutcome {
        let mut out = ResourceRouteOutcome::default();
        // S4: внешний Link-слой → XChaCha20-Poly1305 (open входящего, seal ответов).
        let Ok(plain) = self.outer_open(encrypted_token) else {
            return out;
        };
        out.opened = true;
        // `LINK-PQ-UPGRADE` §3.6 I2: before the budget and before the router —
        // a refused advertisement must not allocate, a foreign packet must
        // not reach a transfer.
        if !self.upgrade_gate_admits(context, &plain) {
            out.quarantine_drops += 1;
            return out;
        }
        // Глобальный допуск — только на responder-линках (непрошеные; тот же
        // аргумент, что у `MAX_RESPONDER_LINKS`) и только для ADV, ПЕРЕД
        // `route`. Отказ говорится вслух `RESOURCE_RCL`'ом — тем же путём, что
        // оба per-Link отказа; усиления нет (RCL короче ADV с картой хешей).
        if context == min_packet::RESOURCE_ADV_CONTEXT
            && self.role == crate::events::LinkRole::Responder
        {
            if let Ok(adv) = ResourceAdvertisement::unpack(&plain) {
                budget.refill(now);
                if !budget.can_admit(adv.t as usize) {
                    self.upgrade_gate_unadmit(&adv.h);
                    out.refused_global += 1;
                    out.sends
                        .push((min_packet::RESOURCE_RCL_CONTEXT, self.outer_seal(&adv.h)));
                    return out;
                }
            }
        }
        let declared_before = self.state.incoming_declared_bytes();
        let r = self.state.route(context, &plain, now);
        let declared_after = self.state.incoming_declared_bytes();
        budget.apply_delta(declared_after as i64 - declared_before as i64);
        for (ctx, pl) in r.sends {
            out.sends.push((ctx, self.outer_seal(&pl)));
        }
        if let Some((rh, data)) = r.completed {
            match self.upgrade_gate.as_mut() {
                None => {
                    out.completed_rhash_hex = Some(hex::encode(&rh));
                    out.completed_lxmf = Some(data);
                }
                // An upgrading Link delivers only the admitted upgrade
                // message, and only at its exact length (§3.2 item 3).
                Some(gate) => match gate.incoming.as_mut().filter(|i| i.hash == rh) {
                    Some(admitted) => {
                        admitted.done = true;
                        match min_ratchet::link_upgrade::check_assembled_len(
                            data.len(),
                            admitted.len,
                        ) {
                            Ok(()) => out.upgrade_message = Some(data),
                            Err(reject) => {
                                tracing::debug!(%reject, "LINK-PQ-UPGRADE: assembled upgrade message dropped");
                                out.quarantine_drops += 1;
                            }
                        }
                    }
                    None => out.quarantine_drops += 1,
                },
            }
        }
        out.upgrade_rx_failed = self.upgrade_rx_lost();
        if let Some(rh) = r.delivered {
            // Один proof → один rhash: это либо tracked-outbox send, либо
            // delivery send (карты не пересекаются). Проверяем обе.
            out.delivered = self.outgoing_ids.remove(&rh);
            out.delivered_delivery = self.outgoing_delivery.remove(&rh);
            out.delivered_watched = self.outgoing_watched.remove(&rh);
        }
        // PKT-F8: тот же маппинг rhash → (send_id, outbox_id), что у
        // `delivered`/`failed`, только исход обратный. Привязку delivery-
        // передачи тоже снимаем: отправителя уже нет, proof по ней не
        // придёт, а хранимый конверт трогать не за что — он остаётся.
        if let Some(rh) = r.rejected {
            out.rejected_any = true;
            out.rejected = self.outgoing_ids.remove(&rh);
            self.outgoing_delivery.remove(&rh);
            self.outgoing_watched.remove(&rh);
        }
        // MSGR-ATTACH-progress: маппим rhash → send_id (single source —
        // outgoing_ids, тот же словарь что для delivered). Если delivered
        // уже remove'нул запись, progress=Some(1.0) тоже честно отбросится
        // (delivery событие уже эмитится отдельно).
        if let Some((rh, p)) = r.outgoing_progress {
            if let Some((send_id, _)) = self.outgoing_ids.get(&rh) {
                out.progress = Some((send_id.clone(), p));
            }
        }
        // MSGR-ATTACH-progress-rx: у receiver'а нет mapping в send_id'ы
        // (это insertion-property отправителя); ключ = hex(rhash) сам по
        // себе. UI создаёт placeholder при первом ResourceReceiveProgress,
        // удаляет при LxmfReceived (когда payload собрался и распарсился).
        // An upgrade message is not user content: no receive progress for it.
        if let Some((rh, p)) = r.incoming_progress.filter(|_| self.upgrade_gate.is_none()) {
            out.incoming_progress = Some((hex::encode(&rh), p));
        }
        out.proof_echo = r.proof_echo;
        out.window_requests = r.window_requests;
        out.refused_oversize = r.refused_oversize;
        out.refused_sessions = r.refused_sessions;
        out.refused_bytes = r.refused_bytes;
        out.accepted = r.accepted;
        out
    }

    /// `RES-INCOMING-UNCAPPED`: сколько входящих Resource'ов сейчас живо
    /// (см. [`ResourceLinkState::incoming_count`]).
    pub fn incoming_count(&self) -> usize {
        self.state.incoming_count()
    }

    /// `LINK-BUDGET-PRODUCT`: сколько байт ОБЪЯВЛЕНО живыми входящими
    /// (см. [`ResourceLinkState::incoming_declared_bytes`]).
    pub fn incoming_declared_bytes(&self) -> usize {
        self.state.incoming_declared_bytes()
    }

    /// `(принято, всего)` part'ов входящих Resource'ов (см.
    /// [`ResourceLinkState::incoming_parts`]).
    pub fn incoming_parts(&self) -> (usize, usize) {
        self.state.incoming_parts()
    }

    /// `PKT-F20`: ЕСТЬ ли прямо сейчас исходящая Resource-передача под эту
    /// строку очереди.
    ///
    /// Нужен delivery-тику: повтор строки перешифровывает тело и стартует
    /// **новый** Resource, прежнего при этом никто не снимает. На теле 128 КБ
    /// (передача ~87 с при тике очереди 10 с) это давало **девять** параллельных
    /// передач одного тела и ×4.3 лишнего эфира.
    ///
    /// **`PKT-F21`: условие вернулось к «существует» — и это следствие замера,
    /// а не упрощение.** Первая редакция гейта требовала «движется» (отдана
    /// хотя бы одна часть), потому что `attachment_e2e` с «существует» вис на
    /// 240 с при `progress` = 0.0, и вывод был «первая передача залипает».
    /// Вывод оказался неверным: передачу убивал повтор из соседней ветки того
    /// же тика — сохранённый кадр в 200 КБ уходил ОДНИМ Link-пакетом и рвал
    /// соединение (разбор — `sender::build_ratchet_datapacket_checked`). После
    /// починки та же сцена доезжает за 4 с с ОДНИМ стартом; «движется» же
    /// стоило ровно одной лишней полной копии тела на каждое сообщение —
    /// `resource_tx_started` = 2 против 1, детерминированно на трёх прогонах.
    ///
    /// Почему «существует» не может заклинить строку навсегда: исходящий
    /// Resource снимает сам себя по `MAX_RETRIES` окон `part_rtx_timeout`
    /// (`TxTick::Failed` → `outgoing.remove`), после чего гейт открывается.
    /// Верхняя граница ожидания — этот watchdog, а не бесконечность.
    pub fn has_outgoing_for_outbox(&self, outbox_id: i64) -> bool {
        self.outgoing_ids
            .iter()
            .filter(|(_, (_, id))| *id == outbox_id)
            .any(|(rh, _)| self.state.outgoing.contains_key(rh))
    }

    /// Слить все привязки исходящих Resource — для lifetime-sync при
    /// teardown Link'а (watchdog STALE): node_loop эмитит `Failed`
    /// каждому `(send_id, outbox_id)`, чтобы UI не висел вечно.
    pub fn drain_outgoing(&mut self) -> Vec<(String, i64)> {
        self.outgoing_ids.drain().map(|(_, v)| v).collect()
    }

    /// Driver-петля retry/timeout (production-обёртка над
    /// [`ResourceLinkState::tick`]): Link-Token-шифрует пере-REQ/cancel
    /// пакеты и маппит провалившиеся исходящие resource-hash'и в
    /// `(send_id, outbox_id)` для emit `SendStatus::Failed`. node_loop
    /// зовёт на `watchdog_tick`.
    pub fn tick(&mut self, now: f64) -> ResourceContextTick {
        let mut out = ResourceContextTick::default();
        // S4: внешний Link-слой → XChaCha20-Poly1305 seal (REQ/cancel пакеты).
        let r = self.state.tick(now);
        out.upgrade_rx_failed = self.upgrade_rx_lost();
        for (ctx, pl) in r.sends {
            out.sends.push((ctx, self.outer_seal(&pl)));
        }
        for rh in r.failed_outgoing {
            self.outgoing_watched.remove(&rh);
            if let Some(ids) = self.outgoing_ids.remove(&rh) {
                out.failed.push(ids);
            }
        }
        out.proof_knocks = r.proof_knocks;
        out.timeout_requests = r.timeout_requests;
        out.gave_up = r.gave_up;
        out.readvertised = r.readvertised;

        // `RES-OUTGOING-NOT-SERIALIZED` измерение: под serialize_outgoing
        // следующий отложенный старт возможен только когда `outgoing`
        // опустел ЗДЕСЬ — proof/ICL/timeout между тиками этот дренаж не
        // будят, задержка до одного периода тика заложена сознательно
        // (см. doc `SERIALIZE_OUTGOING`).
        if serialize_outgoing_measurement() && self.state.outgoing.is_empty() {
            if let Some(pending) = self.outgoing_pending.pop_front() {
                let kind = match &pending {
                    PendingOutgoing::Tracked { .. } => "tracked",
                    PendingOutgoing::Delivery { .. } => "delivery",
                    PendingOutgoing::Untracked { .. } => "untracked",
                };
                if let Ok((ctx, adv_plain)) = self.start_pending(pending) {
                    tracing::info!(kind, now, "RES-SERIALIZE: outgoing dequeued (link freed)");
                    out.sends.push((ctx, self.outer_seal(&adv_plain)));
                }
            }
        } else if !serialize_outgoing_measurement()
            && !self.outgoing_pending.is_empty()
            && !self.stage_in_flight()
        {
            // `STAGE-OVERTAKEN-BY-BODY`: the stage these waited behind is
            // proven or failed. They start as they would have: together.
            while let Some(pending) = self.outgoing_pending.pop_front() {
                let ids = match &pending {
                    PendingOutgoing::Tracked {
                        send_id, outbox_id, ..
                    } => Some((send_id.clone(), *outbox_id)),
                    _ => None,
                };
                match self.start_pending(pending) {
                    Ok((ctx, adv_plain)) => {
                        if ids.is_some() {
                            out.started_tracked += 1;
                        }
                        out.started.push((ctx, self.outer_seal(&adv_plain)));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "STAGE-OVERTAKEN-BY-BODY: deferred start failed");
                        out.failed.extend(ids);
                    }
                }
            }
        }
        out
    }
}

/// Исход `ResourceLinkContext::tick`: Link-encrypted пакеты + провалы.
#[derive(Debug, Default)]
pub struct ResourceContextTick {
    /// Пакеты к отправке (ctx, Link-encrypted payload) — caller лишь
    /// оборачивает `DataPacket::new_for_link`.
    pub sends: Vec<OutPacket>,
    /// Провалившиеся по timeout исходящие `(send_id, outbox_id)`:
    /// caller `outbox_mark_dead` + emit `SendStatus::Failed`.
    pub failed: Vec<(String, i64)>,
    /// PKT-F1: стуки по молчащему proof'у, ушедшие этим тиком (метрика).
    pub proof_knocks: u64,
    /// `PKT-F20`: REQ по таймауту (см. [`ResourceTick::timeout_requests`]).
    pub timeout_requests: u64,
    /// `PKT-F20`: входящие Resource'ы, сдавшиеся этим тиком (см.
    /// [`ResourceTick::gave_up`]).
    pub gave_up: u64,
    /// `PKT-F20`: повторы ADV (см. [`ResourceTick::readvertised`]).
    pub readvertised: u64,
    /// `LINK-PQ-UPGRADE` (§6.2): the admitted upgrade transfer's receiver gave
    /// up this tick: `Failed{resource_rx}`.
    pub upgrade_rx_failed: bool,
    /// `STAGE-OVERTAKEN-BY-BODY`: advertisements of the sends that waited
    /// behind a handshake stage. First starts, not repeats — apart from
    /// `sends`, which the caller counts as retransmits.
    pub started: Vec<OutPacket>,
    /// How many of `started` are tracked sends (`resource_tx_started`).
    pub started_tracked: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Прокачать sender↔receiver через два `ResourceLinkState` поверх
    /// общего session key (как Link Min↔Min), драйвер-петля без
    /// транспорта. **FIFO** (`VecDeque::pop_front`) — моделирует
    /// in-order TCP-доставку (R2 receiver предполагает порядок;
    /// LIFO ломал бы window-scan — это свойство транспорта, не
    /// протокола; 2-node TCP integ-тест = тот же поток по FIFO).
    fn pump(a: &mut ResourceLinkState, b: &mut ResourceLinkState, first: OutPacket) -> Vec<u8> {
        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    return data;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                to_b.extend(r.sends);
            } else {
                panic!("обе очереди пусты — transfer не сошёлся");
            }
        }
        panic!("петля исчерпана");
    }

    /// Как [`pump`], но с ИДУЩИМИ часами: каждый шаг петли двигает время на
    /// `step`. Без этого раунд окна не тарифицируется (`elapsed <= 0`), и
    /// тиринг потолка молчит — ровно то состояние, в котором драйвер жил до
    /// `PKT-F3`-активации.
    fn pump_with_clock(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        first: OutPacket,
        step: f64,
    ) -> Vec<u8> {
        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut now = 1.0f64;
        for _ in 0..2_000_000 {
            now += step;
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, now);
                if let Some((_h, data)) = r.completed {
                    return data;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, now);
                to_b.extend(r.sends);
            } else {
                panic!("обе очереди пусты — transfer не сошёлся");
            }
        }
        panic!("петля исчерпана");
    }

    fn send_one(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        payload: &[u8],
        tag: u8,
        step: f64,
    ) {
        let (_h, first) = a
            .start_send(payload, &[tag; 4], &[tag ^ 0xFF; 4])
            .expect("start_send");
        let got = pump_with_clock(a, b, first, step);
        assert_eq!(got, payload, "тело обязано доехать байт-в-байт");
    }

    /// Несжимаемое тело: bz2 схлопнул бы однобайтовый паттерн в одну часть,
    /// и раундов окна не осталось бы вовсе — тест мерил бы пустоту.
    fn incompressible(len: usize, seed: u32) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut s = seed;
        for x in out.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        out
    }

    /// `RES-CORRUPT-NO-RCL`: не сошедшийся приём говорит об этом отправителю.
    ///
    /// Scene: the two sides hold different Link keys, so the Resource
    /// keystreams differ. The parts arrive and assemble, but the unwhitened
    /// data fails the resource hash. That is `Corrupt`.
    /// До правки приёмник молча исчезал, и отправитель выяснял это только
    /// исчерпав бюджет ретрансмитов.
    #[test]
    fn a_corrupt_assembly_tells_the_sender_instead_of_vanishing() {
        let mut a = ResourceLinkState::new([0x11u8; 64]);
        let mut b = ResourceLinkState::new([0x22u8; 64]); // ДРУГОЙ ключ
        let payload = incompressible(8_000, 0xC0FFEE);

        let (rhash, first) = a
            .start_send(&payload, &[0x7; 4], &[0x9; 4])
            .expect("start_send");

        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut rcl_seen = false;
        for _ in 0..200_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                assert!(
                    r.completed.is_none(),
                    "чужим ключом тело открыться не могло — сцена не та"
                );
                if r.sends.iter().any(|(c, pl)| {
                    *c == min_packet::RESOURCE_RCL_CONTEXT && pl.as_slice() == rhash.as_slice()
                }) {
                    rcl_seen = true;
                    break;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.route(ctx, &p, 0.0).sends);
            } else {
                break;
            }
        }
        assert!(rcl_seen, "приёмник обязан отказать явно, а не исчезнуть");

        // И отказ обязан быть слышен отправителем: его передача — провалена.
        let back = a.route(min_packet::RESOURCE_RCL_CONTEXT, &rhash, 0.0);
        assert_eq!(
            back.rejected.as_deref(),
            Some(rhash.as_slice()),
            "RCL обязан ронять нашу передачу и быть слышен наверх"
        );
    }

    /// `RES-WARM-WINDOW`: второй Resource того же Link'а не платит рампу
    /// заново.
    ///
    /// Единица наблюдения — окно, с которого стартует приём, а не время:
    /// «быстрее» на синтетической сцене без модели эфира ничего не значило бы
    /// (BLE RTT и airtime здесь не мерились). А вот стартовое окно — прямое
    /// следствие переноса и прямо отвечает за число REQ-раундов.
    #[test]
    fn a_second_resource_on_the_same_link_starts_warm() {
        let dk = [0x21u8; 64];
        let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
        let payload = incompressible(40_000, 0x1234_5678);

        assert_eq!(
            b.last_incoming_window, None,
            "до первого приёма переносить нечего"
        );
        send_one(&mut a, &mut b, &payload, 0x11, 0.0);
        let warm = b
            .last_incoming_window
            .expect("окно первого приёма запомнено");
        assert!(
            warm > min_resource::consts::WINDOW,
            "первый приём обязан был разогнать окно выше холодного старта \
             {}, получено {warm}",
            min_resource::consts::WINDOW
        );

        // Второй ресурс: ловим окно, с которым приёмник СОЗДАН, до первого
        // же роста — иначе замер не отличит тёплый старт от быстрой рампы.
        let (_h, first) = a
            .start_send(&payload, &[0x22; 4], &[0x33; 4])
            .expect("start_send");
        let (ctx, plain) = first;
        b.route(ctx, &plain, 1.0);
        let started_at = b
            .incoming
            .values()
            .next()
            .expect("приёмник создан")
            .window()
            .0;
        assert_eq!(
            started_at,
            warm,
            "второй Resource обязан стартовать с окна первого, а не с холодного {}",
            min_resource::consts::WINDOW
        );
    }

    /// `PKT-F3`-активация: с идущими часами потолок окна поднимается тирингом.
    /// До правки драйвер звал бесчасовые `take_request`/`on_part`, и
    /// `WINDOW_MAX_FAST` лежал в `consts.rs` мёртвым.
    #[test]
    fn the_ceiling_only_moves_when_the_driver_supplies_a_clock() {
        let dk = [0x31u8; 64];
        let payload = incompressible(60_000, 0x9ABC_DEF0);

        // Часы стоят — прежнее поведение: потолок стартовый.
        let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
        send_one(&mut a, &mut b, &payload, 0x44, 0.0);
        assert_eq!(
            b.last_incoming_window.expect("окно запомнено"),
            min_resource::consts::WINDOW_MAX_SLOW,
            "без часов окно упирается в стартовый потолок"
        );

        // Часы идут быстро (раунд ≪ секунды) ⇒ скорость выше RATE_FAST,
        // потолок обязан подняться и окно — уйти выше WINDOW_MAX_SLOW.
        let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
        send_one(&mut a, &mut b, &payload, 0x55, 1e-6);
        let fast = b.last_incoming_window.expect("окно запомнено");
        assert!(
            fast > min_resource::consts::WINDOW_MAX_SLOW,
            "тиринг не сработал: окно {fast} не превысило стартовый потолок {}",
            min_resource::consts::WINDOW_MAX_SLOW
        );
    }

    #[test]
    fn coupling_roundtrip_100kb() {
        let dk = [0x5Au8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let mut payload = vec![0u8; 100_000];
        let mut s: u32 = 0xABCDEF01;
        for x in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let (_h, adv) = a
            .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
            .expect("start_send");
        let got = pump(&mut a, &mut b, adv);
        assert_eq!(got, payload, "100KB Resource over coupling byte-equal");
    }

    #[test]
    fn concurrent_two_resources_demux() {
        // advisor-инвариант: 2 одновременных Resource поверх одного
        // Link демультиплексируются по resource-hash (part'ы — по
        // map_hash с правильным random_hash).
        let dk = [0x33u8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);

        let p1: Vec<u8> = (0..50_000u32).map(|x| (x % 251) as u8).collect();
        let p2: Vec<u8> = (0..50_000u32).map(|x| ((x * 7 + 3) % 253) as u8).collect();

        let (_h1, adv1) = a.start_send(&p1, &[1, 1, 1, 1], &[2, 2, 2, 2]).unwrap();
        let (_h2, adv2) = a.start_send(&p2, &[3, 3, 3, 3], &[4, 4, 4, 4]).unwrap();

        // Интерливим: оба adv в очередь (FIFO=in-order TCP), общая
        // петля до сбора обоих — part'ы двух Resource перемешаны в
        // одном потоке, демультиплексор обязан развести по resource-
        // hash / map_hash(ЕГО random_hash).
        use std::collections::VecDeque;
        let mut q_b: VecDeque<OutPacket> = VecDeque::from([adv1, adv2]);
        let mut q_a: VecDeque<OutPacket> = VecDeque::new();
        let mut got1: Option<Vec<u8>> = None;
        let mut got2: Option<Vec<u8>> = None;
        for _ in 0..8_000_000 {
            if got1.is_some() && got2.is_some() {
                break;
            }
            if let Some((ctx, p)) = q_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                if let Some((h, data)) = r.completed {
                    if h == _h1 {
                        got1 = Some(data);
                    } else if h == _h2 {
                        got2 = Some(data);
                    }
                }
                q_a.extend(r.sends);
            } else if let Some((ctx, p)) = q_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                q_b.extend(r.sends);
            } else {
                break;
            }
        }
        assert_eq!(got1.as_deref(), Some(p1.as_slice()), "resource1 demux");
        assert_eq!(got2.as_deref(), Some(p2.as_slice()), "resource2 demux");
    }

    /// R4b-integ C1: production-обёртка end-to-end через ЗАШИФРОВАННУЮ
    /// Link-границу (как node_loop). РЕАЛЬНЫЙ signed-LXMF с вложением-
    /// изображением (multi-part Resource) едет A→B байт-в-байт +
    /// parse+verify; A получает `delivered = (send_id, outbox_id)`
    /// (привязка resource-hash, без которой нечем emit'ить Delivered).
    #[test]
    fn context_roundtrip_signed_lxmf_with_image_tracks_delivery() {
        use min_identity::{Destination, PrivateIdentity};
        use std::collections::VecDeque;

        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        // ~6 KB изображение → заведомо multi-part Resource (SDU=431).
        let mut img = vec![0u8; 6144];
        let mut s: u32 = 0xC0FFEE11;
        for x in img.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let raw_lxmf = min_lxmf::build_with_attachments(
            &alice,
            bob_dest.hash,
            1.0,
            b"photo",
            None,
            None,
            Some(("png", &img)),
            &[],
        );

        let dk = [0x7Au8; 64];
        let link_id = [0x5Cu8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let adv = a
            .start_send_tracked(&raw_lxmf, &[1, 2, 3, 4], &[9, 8, 7, 6], "snd-x".into(), 77)
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");

        // pump поверх on_link_packet (Link-encrypted boundary, FIFO =
        // in-order TCP, как другие тесты).
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([adv]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut completed: Option<Vec<u8>> = None;
        let mut delivered: Option<(String, i64)> = None;
        for _ in 0..2_000_000 {
            if completed.is_some() && delivered.is_some() {
                break;
            }
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.on_link_packet(ctx, &p, 0.0);
                if let Some(d) = r.completed_lxmf {
                    completed = Some(d);
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.on_link_packet(ctx, &p, 0.0);
                if let Some(d) = r.delivered {
                    delivered = Some(d);
                }
                to_b.extend(r.sends);
            } else {
                break;
            }
        }

        let got = completed.expect("B собрал Resource");
        assert_eq!(got, raw_lxmf, "signed-LXMF байт-в-байт через Resource");
        let parsed = min_lxmf::parse(&got).expect("parse signed-LXMF");
        assert_eq!(parsed.content, b"photo");
        assert_eq!(parsed.image.as_ref().map(|(t, _)| t.as_str()), Some("png"));
        assert_eq!(
            parsed.image.as_ref().map(|(_, b)| b.as_slice()),
            Some(img.as_slice())
        );
        min_lxmf::verify(&parsed, &alice.public(), &got).expect("signature verifies");
        assert_eq!(
            delivered,
            Some(("snd-x".to_string(), 77)),
            "A emit'ит Delivered с (send_id, outbox_id)"
        );
    }

    /// RESOURCE-RETRY: драйвер-петля с потерей part'а. Транспорт роняет
    /// один RESOURCE-part — без watchdog'а приём застрял бы навсегда
    /// (`outstanding>0`). `tick` обеих сторон по истечении part-timeout
    /// пере-запрашивает дыру и transfer сходится байт-в-байт.
    fn pump_lossy(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        first: OutPacket,
        drop_kth_part: usize,
    ) -> Vec<u8> {
        use std::collections::VecDeque;
        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut now = 0.0f64;
        let mut part_seen = 0usize;
        let mut dropped = false;
        let mut empty_rounds = 0usize;
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                // Ровно один part-пакет «теряется» в сети.
                if ctx == RESOURCE_CONTEXT && !dropped {
                    part_seen += 1;
                    if part_seen == drop_kth_part {
                        dropped = true;
                        continue;
                    }
                }
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    return data;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                to_b.extend(r.sends);
            } else {
                // Обе очереди пусты — transfer застрял на потерянном part'е.
                // Продвигаем часы за part-timeout и тикаем обе стороны.
                // Первый tick лишь взводит дедлайн (Idle); re-request придёт
                // на следующем окне ⇒ допускаем несколько tick-раундов.
                now += timeout + 0.5;
                let rb = b.tick(now);
                assert!(rb.failed_outgoing.is_empty(), "у b нет исходящих");
                for s in rb.sends {
                    to_a.push_back(s);
                }
                let ra = a.tick(now);
                for s in ra.sends {
                    to_b.push_back(s);
                }
                if to_a.is_empty() && to_b.is_empty() {
                    empty_rounds += 1;
                    assert!(
                        empty_rounds <= min_resource::consts::MAX_RETRIES as usize + 5,
                        "tick не дал восстановления (now={now})"
                    );
                } else {
                    empty_rounds = 0;
                }
            }
        }
        panic!("петля исчерпана — recovery не сошёлся");
    }

    #[test]
    fn lossy_part_recovered_via_tick() {
        let dk = [0x5Au8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let mut payload = vec![0u8; 4000];
        let mut s: u32 = 0x0BADF00D;
        for x in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let (_h, adv) = a
            .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
            .expect("start_send");
        let got = pump_lossy(&mut a, &mut b, adv, 3);
        assert_eq!(
            got, payload,
            "потерянный part восстановлен через tick re-request"
        );
    }

    /// `SIM-FIND-13-S3`: транспорт роняет САМО advertisement — и передача всё
    /// равно сходится, потому что sender-tick повторяет ADV.
    ///
    /// Это не вариант `lossy_part_recovered_via_tick`: потерянный part
    /// восстанавливает receiver своим `REQ`, а потерянный ADV восстанавливать
    /// НЕКОМУ — получатель ещё не существует, он рождается из этого пакета. До
    /// правки такая потеря убивала всю передачу целиком (замер `SIM-FIND-13`:
    /// 29% ответов с бандлом гибли именно так), и повторить её мог только новый
    /// запрос сверху — то есть заново все 17 part'ов.
    #[test]
    fn lost_advertisement_recovered_via_readvertise() {
        use std::collections::VecDeque;
        let dk = [0x2Bu8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let mut payload = vec![0u8; 6915]; // размер PQ-бандла
        let mut s: u32 = 0x13571357;
        for x in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *x = (s >> 24) as u8;
        }
        let (_h, adv) = a
            .start_send(&payload, &[4, 4, 4, 4], &[5, 5, 5, 5])
            .expect("start_send");

        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut to_b: VecDeque<OutPacket> = VecDeque::new();
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        // Первый ADV НЕ доезжает — просто не кладём его в очередь.
        drop(adv);
        let mut now = 0.0f64;
        let mut readvertised = 0usize;
        let mut got: Option<Vec<u8>> = None;
        for _ in 0..2_000_000 {
            if got.is_some() {
                break;
            }
            if let Some((ctx, p)) = to_b.pop_front() {
                if ctx == RESOURCE_ADV_CONTEXT {
                    readvertised += 1;
                }
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    got = Some(data);
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p, 0.0);
                to_b.extend(r.sends);
            } else {
                now += timeout + 0.5;
                for s in b.tick(now).sends {
                    to_a.push_back(s);
                }
                let ra = a.tick(now);
                assert!(
                    ra.failed_outgoing.is_empty(),
                    "отправка не должна провалиться: повторов ADV ещё не исчерпано (now={now})"
                );
                for s in ra.sends {
                    to_b.push_back(s);
                }
                assert!(
                    now < 600.0,
                    "повтор ADV не восстановил передачу (readvertised={readvertised})"
                );
            }
        }
        assert_eq!(
            got.as_deref(),
            Some(payload.as_slice()),
            "передача собралась после потери advertisement'а"
        );
        assert_eq!(
            readvertised, 1,
            "получатель должен увидеть РОВНО один повтор ADV: \
             первый потерян, второй завёл передачу"
        );
    }

    /// `SIM-FIND-13-S3`, обратная сторона: повторы ADV не бесконечны. Если
    /// получателя нет вообще, отправка обязана честно провалиться после
    /// `MAX_ADV_RETRIES`, а не висеть, повторяя 6.9 КБ объявления в пустоту.
    #[test]
    fn readvertise_gives_up_after_max_adv_retries() {
        let dk = [0x3Cu8; 64];
        let mut a = ResourceLinkState::new(dk);
        let (_h, _adv) = a
            .start_send(&[0xAB; 4000], &[6, 6, 6, 6], &[7, 7, 7, 7])
            .expect("start_send");

        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut now = 0.0f64;
        let mut readvertise_count = 0usize;
        let mut failed = false;
        for _ in 0..64 {
            now += timeout + 0.5;
            let r = a.tick(now);
            readvertise_count += r
                .sends
                .iter()
                .filter(|(ctx, _)| *ctx == RESOURCE_ADV_CONTEXT)
                .count();
            if !r.failed_outgoing.is_empty() {
                failed = true;
                break;
            }
        }
        assert!(failed, "отправка обязана провалиться, а не висеть");
        assert_eq!(
            readvertise_count,
            min_resource::consts::MAX_ADV_RETRIES as usize,
            "повторов ADV должно быть ровно MAX_ADV_RETRIES до отказа"
        );
    }

    /// Прокачать передачу A→B до сборки у B, **потеряв по пути каждый
    /// `RESOURCE_PRF`**. Возвращает число выброшенных proof'ов.
    ///
    /// Это и есть сцена `PKT-F1` в чистом виде: у получателя данные лежат,
    /// отправитель об этом не знает.
    fn pump_dropping_proof(
        a: &mut ResourceLinkState,
        b: &mut ResourceLinkState,
        first: OutPacket,
    ) -> (usize, Option<Vec<u8>>) {
        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut dropped = 0usize;
        let mut got: Option<Vec<u8>> = None;
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.route(ctx, &p, 0.0);
                if let Some((_h, data)) = r.completed {
                    got = Some(data);
                }
                for (c, pl) in r.sends {
                    if c == RESOURCE_PRF_CONTEXT {
                        dropped += 1;
                        continue;
                    }
                    to_a.push_back((c, pl));
                }
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.route(ctx, &p, 0.0).sends);
            } else {
                return (dropped, got);
            }
        }
        panic!("петля исчерпана");
    }

    /// `PKT-F1`: единственный потерянный `RESOURCE_PRF` больше не хоронит
    /// доставленную передачу.
    ///
    /// До правки клетка была тупиковой: приёмник формировал proof ровно один
    /// раз при сборке и тут же удалялся, отправитель в `AWAITING_PROOF` только
    /// считал окна молчания. Здесь проверяется весь путь починки: стук
    /// последним part'ом → TIME_WAIT-след → повторный proof → отправитель
    /// COMPLETE. Плюс граница: след не вечен.
    #[test]
    fn lost_proof_is_repaired_by_a_knock() {
        let dk = [0x4Bu8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
        let (rhash, adv) = a
            .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
            .expect("start_send");

        let (dropped, got) = pump_dropping_proof(&mut a, &mut b, adv);
        assert_eq!(dropped, 1, "ровно один proof — и он потерян");
        assert_eq!(
            got.as_deref(),
            Some(payload.as_slice()),
            "данные У ПОЛУЧАТЕЛЯ"
        );

        // Отправитель молчания не понимает: тикаем до первого стука.
        let mut now = 0.0f64;
        let knock = loop {
            now += min_resource::consts::WATCHDOG_MAX_SLEEP;
            assert!(now < 1000.0, "стук так и не случился");
            let t = a.tick(now);
            assert!(
                t.failed_outgoing.is_empty(),
                "отказ не должен опережать стук"
            );
            if t.proof_knocks > 0 {
                assert_eq!(t.proof_knocks, 1, "один стук на окно");
                break t
                    .sends
                    .into_iter()
                    .find(|(c, _)| *c == RESOURCE_CONTEXT)
                    .expect("стук едет как обычный part");
            }
        };

        let echoed = b.route(knock.0, &knock.1, 0.0);
        assert!(echoed.proof_echo, "приёмник в TIME_WAIT обязан ответить");
        let (pctx, proof) = echoed
            .sends
            .into_iter()
            .find(|(c, _)| *c == RESOURCE_PRF_CONTEXT)
            .expect("повторный proof");
        assert_eq!(
            a.route(pctx, &proof, 0.0).delivered,
            Some(rhash),
            "повторный proof обязан завершить ту же передачу"
        );

        // Граница: след живёт TIME_WAIT, не дольше. Иначе состояние узла росло
        // бы с каждым принятым Resource'ом.
        b.tick(now);
        b.tick(now + min_resource::consts::PROOF_ECHO_TIME_WAIT + 1.0);
        assert!(
            !b.route(knock.0, &knock.1, 0.0).proof_echo,
            "истёкший след отвечать не должен"
        );
    }

    /// `PKT-F1` контрфакт: **тот же бинарь** с `proof_knocks = 0` на той же
    /// сцене. Ни стука, ни следа — передача, лежащая у получателя целиком,
    /// объявляется провалом, и наверх уходит `Failed` (то есть сообщение
    /// поедет заново).
    ///
    /// Этот тест — не дубль предыдущего: он фиксирует, что рука замера
    /// действительно ВЫКЛЮЧАЕТ механизм, а не ослабляет его.
    #[test]
    fn without_knocks_the_delivered_transfer_is_declared_failed() {
        let dk = [0x4Bu8; 64];
        let link_id = [0x33u8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);
        a.set_proof_knocks(0);
        b.set_proof_knocks(0);

        let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
        let first = a
            .start_send_tracked(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6], "snd-f1".into(), 11)
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");

        use std::collections::VecDeque;
        let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut completed = false;
        for _ in 0..2_000_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.on_link_packet(ctx, &p, 0.0);
                completed |= r.completed_lxmf.is_some();
                for (c, pl) in r.sends {
                    if c == RESOURCE_PRF_CONTEXT {
                        continue; // потеря того самого одного пакета
                    }
                    to_a.push_back((c, pl));
                }
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.on_link_packet(ctx, &p, 0.0).sends);
            } else {
                break;
            }
        }
        assert!(completed, "получатель собрал ресурс");

        let mut now = 0.0f64;
        let mut failed: Vec<(String, i64)> = Vec::new();
        let mut knocks = 0u64;
        while now < 1000.0 && failed.is_empty() {
            now += min_resource::consts::WATCHDOG_MAX_SLEEP;
            let t = a.tick(now);
            knocks += t.proof_knocks;
            failed = t.failed;
        }
        assert_eq!(knocks, 0, "рука ВЫКЛ не имеет права стучать");
        assert_eq!(
            failed,
            vec![("snd-f1".to_string(), 11)],
            "доставленная передача объявляется провалом — это и есть цена PKT-F1"
        );
    }

    /// `PKT-F8`: получатель сдался и прислал `RESOURCE_RCL` — отправитель
    /// обязан УЗНАТЬ об этом сразу, а не выяснить по смерти Link'а.
    ///
    /// Сцена как в проде: A начинает отслеживаемую передачу, ADV доезжает, а
    /// дальше между сторонами глухо. Приёмник B исчерпывает повторы и шлёт
    /// RCL. До правки этот пакет попадал в общую с ICL ветку `on_cancel`,
    /// которая молча выбрасывала отправителя: `outgoing_ids` держал строку,
    /// `Failed` не эмитился, а `TxTick::Failed` для уже снятого отправителя
    /// не приходил никогда. Единственным выходом оставался teardown Link'а
    /// по `STALE_TIME` (720 с) — при живом keepalive не наступающий вовсе.
    #[test]
    fn receiver_rcl_fails_the_tracked_send() {
        let dk = [0x6Eu8; 64];
        let link_id = [0xA1u8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let (ctx, adv) = a
            .start_send_tracked(
                &[0x5Au8; 4000],
                &[1, 2, 3, 4],
                &[9, 8, 7, 6],
                "snd-r".into(),
                42,
            )
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");
        // ADV доехал — B завёл приёмник и попросил первое окно.
        let _ = b.on_link_packet(ctx, &adv, 0.0);

        // Дальше тишина: part'ы до B не доходят, его REQ до A не доходят.
        // B тикает, пока не исчерпает повторы и не отвергнет передачу.
        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut now = 0.0f64;
        let mut rcl: Option<Vec<u8>> = None;
        for attempt in 0..(min_resource::consts::MAX_RETRIES as usize + 8) {
            // Шаг сцены обязан СЛЕДОВАТЬ за механизмом, а не быть константой.
            // `RES-RETRY-NO-BACKOFF` сделал окно растущим
            // (`retry_extra_wait = PER_RETRY_DELAY * retries`), и прежний
            // постоянный шаг `timeout + 0.5` покрывал только первый откат: уже
            // на втором требуется 1.0 с, и приёмник переставал исчерпывать
            // повторы — рука краснела не на дефекте, а на своей арифметике.
            now += timeout + min_resource::consts::retry_extra_wait(attempt as u32) + 0.5;
            for (c, payload) in b.tick(now).sends {
                if c == RESOURCE_RCL_CONTEXT {
                    rcl = Some(payload);
                }
            }
            if rcl.is_some() {
                break;
            }
        }
        let rcl = rcl.expect("приёмник обязан отвергнуть передачу через RESOURCE_RCL");

        // RCL на чужой hash — не наш провал: выдумывать его в UI нечестно.
        let bogus = b.outer_seal(&[0xEEu8; RESOURCE_HASH_LEN]);
        assert!(
            a.on_link_packet(RESOURCE_RCL_CONTEXT, &bogus, 0.0)
                .rejected
                .is_none(),
            "RCL на неизвестный resource-hash не должен ронять чужую отправку"
        );

        let out = a.on_link_packet(RESOURCE_RCL_CONTEXT, &rcl, 0.0);
        assert_eq!(
            out.rejected,
            Some(("snd-r".to_string(), 42)),
            "RCL обязан вернуть (send_id, outbox_id) для emit'а Failed"
        );
        // Привязка снята ⇒ teardown того же Link'а не сообщит о провале
        // ВТОРОЙ раз (двойной Failed на одно сообщение).
        assert!(
            a.drain_outgoing().is_empty(),
            "отвергнутая передача не должна оставаться в outgoing_ids"
        );
    }

    /// `PKT-F8`, вторая половина расщепления: `RESOURCE_ICL` — про ВХОДЯЩИЙ
    /// Resource и не смеет трогать наш исходящий (`Link.py:1131-1138` идёт
    /// только по `incoming_resources`). До правки общая ветка снимала
    /// отправителя и по ICL — а значит и честный провал по таймауту после
    /// этого уже не наступал: передача просто переставала существовать.
    #[test]
    fn icl_does_not_touch_our_outgoing_send() {
        let mut a = ResourceLinkState::new([0x1Du8; 64]);
        let (rhash, _adv) = a
            .start_send(&[0x11u8; 4000], &[1, 1, 1, 1], &[2, 2, 2, 2])
            .expect("start_send");

        let out = a.route(RESOURCE_ICL_CONTEXT, &rhash, 0.0);
        assert!(out.rejected.is_none(), "ICL — не отказ по нашей отправке");

        // Отправитель жив ⇒ дожимает повторы ADV и проваливается ЧЕСТНО,
        // сообщив свой rhash наверх. Общая ветка снимала его молча, и
        // `failed_outgoing` не приходил уже никогда.
        let timeout = min_resource::consts::PART_RTX_TIMEOUT;
        let mut now = 0.0f64;
        let mut failed: Vec<Vec<u8>> = Vec::new();
        for _ in 0..(min_resource::consts::MAX_ADV_RETRIES as usize + 8) {
            now += timeout + 0.5;
            failed = a.tick(now).failed_outgoing;
            if !failed.is_empty() {
                break;
            }
        }
        assert_eq!(
            failed,
            vec![rhash],
            "ICL не должен был убить отправителя — провал приходит по таймауту"
        );
    }

    /// P2 (roadmap §4.3): сильно сжимаемый Resource идёт через bz2
    /// (`start_send` выставит `c=true`) и собирается байт-в-байт.
    /// Рассогласование флага дало бы hash-mismatch → `Corrupt` → pump
    /// не сошёлся бы; успешный round-trip валидирует seam compress↔
    /// decompress сквозь шифрование/нарезку.
    #[test]
    fn compressible_resource_roundtrips_via_bz2() {
        let dk = [0x77u8; 64];
        let mut a = ResourceLinkState::new(dk);
        let mut b = ResourceLinkState::new(dk);
        // 20 KB повтора → bz2 ужмёт многократно (см. compress unit-тест).
        let payload = vec![0xCDu8; 20_000];
        let (_h, adv) = a
            .start_send(&payload, &[2, 2, 2, 2], &[7, 7, 7, 7])
            .expect("start_send");
        let got = pump(&mut a, &mut b, adv);
        assert_eq!(got, payload, "сжатый Resource собрался байт-в-байт");
    }

    /// `PKT-F20`/`PKT-F21`: гейт delivery-тика держит передачу **с момента
    /// объявления**, а не с первой отданной части.
    ///
    /// Раньше здесь стоял обратный контракт («ADV ушёл, но части не поехали ⇒
    /// повтор разрешён») — он компенсировал дефект `PKT-F21` в соседней ветке
    /// того же тика и стоил лишней полной копии тела на каждое сообщение: окно
    /// между ADV и первым REQ всегда ненулевое, и тик, попавший в него, начинал
    /// вторую передачу. Замер `attachment_e2e` после починки: `resource_tx_started`
    /// 2 → 1, детерминированно.
    ///
    /// Тест держит обе границы: гейт закрыт сразу после `start_send_tracked` и
    /// остаётся закрытым, когда части поехали, — но отвечает только про СВОЮ
    /// строку очереди.
    #[test]
    fn the_gate_holds_a_transfer_from_the_advertisement_on() {
        let dk = [0x5Au8; 64];
        let link_id = [0xC7u8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
        let adv = a
            .start_send_tracked(&payload, &[3, 1, 4, 1], &[5, 9, 2, 6], "snd-g1".into(), 77)
            .expect("start_send_tracked")
            .expect("not queued (serialize_outgoing off)");

        assert!(
            a.has_outgoing_for_outbox(77),
            "ADV ушёл ⇒ передача уже занимает эфир, и вторая копия его только делит"
        );
        assert!(
            !a.has_outgoing_for_outbox(78),
            "гейт обязан отвечать про СВОЮ строку очереди, а не про любую"
        );

        // Приёмник принимает объявление и просит первое окно ⇒ части поехали.
        let r = b.on_link_packet(adv.0, &adv.1, 0.0);
        for (ctx, pl) in r.sends {
            a.on_link_packet(ctx, &pl, 0.0);
        }

        assert!(
            a.has_outgoing_for_outbox(77),
            "передача пошла — гейт тем более закрыт"
        );
    }

    // ──────────── RES-INCOMING-UNCAPPED: потолки входящих ────────────

    /// Объявление с ЗАДАННЫМ объявленным размером и уникальным
    /// resource-hash'ем.
    ///
    /// Размер подделывается, а не набирается настоящей нагрузкой, и это не
    /// срезание угла: потолок проверяет `adv.t`, то есть ровно ту величину,
    /// которую противник и пишет от руки. Собирать под неё восемь мегабайт
    /// значило бы мерить аллокатор вместо потолка.
    fn advertisement_declaring(size: usize, tag: u8) -> ResourceAdvertisement {
        let (_tx, mut adv) = min_resource::sender::ResourceSender::new(
            &[0xC3u8; 8],
            &[0xC3u8; 8],
            false,
            &[1, 2, 3, 4],
            &[tag, tag, tag, tag],
            SDU,
            None,
            |p| p.to_vec(),
        )
        .expect("крошечный отправитель обязан собраться");
        adv.t = size as u64;
        adv.n = (size.div_ceil(SDU)) as u64;
        adv.h = vec![tag; min_packet::resource::RESOURCE_HASH_LEN];
        adv.o = adv.h.clone();
        adv
    }

    /// `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND`: гейт видит принимаемый Resource.
    ///
    /// Различитель — именно ВТОРАЯ рука: на прежнем коде обе давали `false`,
    /// то есть «входящих нет» и «входящие есть, но их не видно» были
    /// неразличимы, и снос контекста по proof'у на исходящую половину убивал
    /// приём на середине. Первая рука здесь положительный контроль: она
    /// доказывает, что гейт не заклинило на `true`.
    ///
    /// Справка об исполнении: `incoming_count` между руками обязан пройти
    /// 0 → 1. Без него зелёная рука не отличалась бы от руки, где объявление
    /// не доехало вовсе.
    #[test]
    fn a_link_receiving_a_resource_is_not_reported_as_idle() {
        let dk = [0x93u8; 64];
        let link_id = [0xC7u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        assert_eq!(b.incoming_count(), 0, "сцена начата не с пустого приёмника");
        assert!(
            !b.has_pending_transfers(),
            "пустой контекст обязан читаться как свободный, иначе гейт заклинен на `true` \
             и вторая рука зеленела бы сама собой"
        );

        let adv = advertisement_declaring(4096, 0x11);
        let sealed = a.outer_seal(&adv.pack(0));
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
        assert_eq!(
            r.accepted, 1,
            "объявление не принято — сцена не исполнилась"
        );
        assert_eq!(
            b.incoming_count(),
            1,
            "приёмник не завёл сессию: дальше мерить нечего"
        );
        assert!(
            b.incoming_declared_bytes() > 0,
            "объявленные байты не учтены — снос контекста утёк бы из глобального бюджета"
        );

        assert!(
            b.has_pending_transfers(),
            "Link с принимаемым Resource'ом объявлен свободным: proof по исходящей \
             половине снесёт контекст вместе с приёмником"
        );
    }

    /// Поток объявлений упирается в потолок ЧИСЛА, а не в бюджет байт.
    ///
    /// Объявления здесь крошечные намеренно: бюджет `MAX_INCOMING_BYTES` их
    /// не замечает, поэтому остановить поток может только счётчик сессий. Без
    /// этого разделения две руки мерили бы один и тот же потолок и вторая
    /// была бы украшением — а закрывают они разные нападения.
    #[test]
    fn a_flood_of_tiny_advertisements_stops_at_the_session_cap() {
        let dk = [0x71u8; 64];
        let link_id = [0xB2u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        const EXTRA: usize = 5;
        let mut refused_sessions = 0u64;
        let mut refused_other = 0u64;
        let mut accepted_counter = 0u64;
        let mut rcls = 0usize;
        for i in 0..(MAX_INCOMING_RESOURCES + EXTRA) {
            let adv = advertisement_declaring(64, i as u8);
            let sealed = a.outer_seal(&adv.pack(0));
            let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
            refused_sessions += r.refused_sessions;
            refused_other += r.refused_bytes + r.refused_oversize;
            accepted_counter += r.accepted;
            rcls += r
                .sends
                .iter()
                .filter(|(c, _)| *c == RESOURCE_RCL_CONTEXT)
                .count();
        }
        let accepted = b.incoming_count();

        assert_eq!(
            accepted, MAX_INCOMING_RESOURCES,
            "принято не столько, сколько разрешает потолок"
        );
        assert_eq!(
            refused_sessions, EXTRA as u64,
            "отказ обязан быть назван ЧИСЛОМ: без счётчика потолок виден только \
             по отсутствию передачи, а это неотличимо от потери пакета"
        );
        assert_eq!(
            refused_other, 0,
            "остановил поток НЕ тот потолок: крошечные объявления не должны \
             упираться ни в бюджет байт, ни в размер"
        );
        assert_eq!(
            rcls, EXTRA,
            "на каждый отказ обязан уехать RESOURCE_RCL: молчаливый отказ \
             отправитель выясняет ретрансмитами"
        );
        // `LINK-BUDGET-PRODUCT`: справка об исполнении для приёмного счётчика.
        // Без неё его ноль в снапшоте читался бы как «нападения не было», а не
        // как «счётчик не проведён».
        assert_eq!(
            accepted_counter, accepted as u64,
            "счётчик `accepted` разошёлся с картой приёмников ({accepted_counter} \
             против {accepted}) — проводка считает не то, что происходит"
        );
    }

    /// Десяток КРУПНЫХ объявлений упирается в бюджет байт, а не в число.
    ///
    /// Пара к руке выше и её различитель: принятых здесь заведомо МЕНЬШЕ
    /// потолка сессий, то есть остановил поток именно бюджет. Без этой руки
    /// потолок на число выглядел бы достаточным — а 144 приёмника по мегабайту
    /// это 144 МиБ на один Link, то есть «кап есть, исчерпание осталось».
    #[test]
    fn a_few_huge_advertisements_stop_at_the_byte_budget() {
        let dk = [0x72u8; 64];
        let link_id = [0xB3u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let huge = min_resource::consts::MAX_TRANSFER_SIZE;
        let fits = MAX_INCOMING_BYTES / huge;
        let attempts = fits + 3;
        assert!(
            attempts < MAX_INCOMING_RESOURCES,
            "сцена обязана оставаться ниже потолка сессий, иначе руки мерят \
             один и тот же потолок"
        );

        let mut refused_bytes = 0u64;
        let mut refused_other = 0u64;
        let mut accepted_counter = 0u64;
        for i in 0..attempts {
            let adv = advertisement_declaring(huge, i as u8);
            let sealed = a.outer_seal(&adv.pack(0));
            let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
            refused_bytes += r.refused_bytes;
            refused_other += r.refused_sessions + r.refused_oversize;
            accepted_counter += r.accepted;
        }
        let accepted = b.incoming_count();
        assert_eq!(
            accepted_counter, accepted as u64,
            "счётчик `accepted` разошёлся с картой приёмников"
        );
        // `LINK-BUDGET-PRODUCT`: та же сцена отвечает и за объявленные байты —
        // величину, поверх которой встанет глобальный бюджет.
        assert_eq!(
            b.incoming_declared_bytes(),
            accepted * huge,
            "объявленные байты разошлись с тем, что приняли"
        );

        assert_eq!(
            accepted, fits,
            "бюджет пустил не столько, сколько в него влезает"
        );
        assert!(
            accepted * huge <= MAX_INCOMING_BYTES && (accepted + 1) * huge > MAX_INCOMING_BYTES,
            "принято {accepted} × {huge} Б — это не край бюджета {MAX_INCOMING_BYTES}"
        );
        assert_eq!(
            refused_bytes,
            (attempts - fits) as u64,
            "отказ по бюджету обязан быть назван числом"
        );
        assert_eq!(
            refused_other, 0,
            "остановил поток НЕ бюджет: крупные объявления не должны упираться \
             ни в число сессий, ни в размер одного"
        );
    }

    /// Объявление больше того, что вообще способен произвести честный
    /// отправитель, отвергается — и отказ ВИДЕН.
    ///
    /// До этой правки `accept` отказывал молча (`let Ok(rx) = … else
    /// { return }`), то есть уже стоявший потолок на `total_parts` не был
    /// виден ни одному прогону: ноль в отчёте значил «не видно», а не «не
    /// было».
    #[test]
    fn an_oversized_advertisement_is_refused_out_loud() {
        let dk = [0x73u8; 64];
        let link_id = [0xB4u8; 16];
        let a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);

        let adv = advertisement_declaring(min_resource::consts::MAX_TRANSFER_SIZE + 1, 0x5C);
        let sealed = a.outer_seal(&adv.pack(0));
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);

        assert_eq!(
            b.incoming_count(),
            0,
            "отвергнутый Resource не должен занять место"
        );
        assert_eq!(r.refused_oversize, 1, "отказ по размеру не назван числом");
        assert_eq!(
            r.refused_sessions + r.refused_bytes,
            0,
            "отказ приписан не той причине — счётчики перепутаны местами"
        );
        assert_eq!(
            r.sends
                .iter()
                .filter(|(c, _)| *c == RESOURCE_RCL_CONTEXT)
                .count(),
            1,
            "отказ по размеру тоже обязан уехать RESOURCE_RCL"
        );
    }

    /// `STAGE-OVERTAKEN-BY-BODY`: a body sent while a handshake stage is in
    /// flight on the Link starts only after that stage is proven — the peer
    /// has then assembled the stage, and it opens the body under the session
    /// the stage completed. Started concurrently, a body that overtook a
    /// WELCOME with a lost part was proven undecryptable (`long_body` seed 9).
    #[test]
    fn a_body_waits_for_the_handshake_stage_in_flight() {
        let dk = [0x5Du8; 64];
        let link_id = [0x3Eu8; 16];
        let mut a = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Initiator);
        let mut b = ResourceLinkContext::new(dk, link_id, crate::events::LinkRole::Responder);
        let stage_adv = a
            .start_send_stage(&[0x57u8; 992], &[1, 2, 3, 4], &[5, 6, 7, 8])
            .expect("start_send_stage")
            .expect("not queued (serialize_outgoing off)");
        let deferred = a
            .start_send_tracked(
                &[0xB0u8; 4370],
                &[4, 3, 2, 1],
                &[8, 7, 6, 5],
                "wl-0".into(),
                1,
            )
            .expect("start_send_tracked");
        assert!(
            deferred.is_none(),
            "the body started while the stage was in flight"
        );
        assert!(
            a.tick(0.0).started.is_empty(),
            "the body started before the stage was proven"
        );

        let mut to_b: VecDeque<OutPacket> = VecDeque::from([stage_adv]);
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let mut stage_assembled = false;
        for _ in 0..10_000 {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.on_link_packet(ctx, &p, 0.0);
                stage_assembled |= r.completed_lxmf.is_some();
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                to_b.extend(a.on_link_packet(ctx, &p, 0.0).sends);
            } else {
                break;
            }
        }
        assert!(stage_assembled, "the stage transfer did not converge");

        let t = a.tick(0.0);
        assert_eq!(
            t.started.len(),
            1,
            "the stage is proven, the body starts now"
        );
        assert_eq!(
            t.started_tracked, 1,
            "and it counts as a started tracked send"
        );
    }
}
