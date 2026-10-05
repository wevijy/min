// SPDX-License-Identifier: Apache-2.0
//! Sender (initiator) state-machine Resource (sans-io). Транскрипт
//! `python-rns/RNS/Resource.py` отправляющей стороны:
//! `__init__`-initiator (`:384-478`: prep+encrypt+hashmap) →
//! `advertise`/`ResourceAdvertisement` (`:508-541,1278-1355`) →
//! `request` (`:982-1074`: отдача part'ов + HMU) → `validate_proof`
//! (`:782-797`).
//!
//! **Sans-io швы** (как `min-channel`): два независимых 4-байт
//! random'а и link-encrypt поставляет драйвер/RNG — детерминизм для
//! golden/round-trip (паттерн monkeypatch `get_random_hash` в
//! Channel/LRRTT-генераторах):
//!   * `prefix_random` (`Resource.py:405/412`) — префикс перед encrypt
//!     (получатель срезает вслепую, R2);
//!   * `resource_random` (`:440`) — `self.random_hash`: основа
//!     `hash`/`map_hash`/`adv.r`.
//!
//! **Осознанный scope R3 (advisor-санкц. carry):** один сегмент
//! (≤`MAX_EFFICIENT_SIZE` 1 MiB-1 — кейс ATTACH/FILE). >1 MiB
//! `__prepare_next_segment`/recursive-segments (`:765-826`) +
//! RTT/EIFR/watchdog-retry = carry (как S2c/R2). Collision-guard:
//! sans-io не имеет RNG → коллизия map_hash в окне = `Err` драйверу
//! (python `:457-460` регенерит random_hash; здесь driver-retry).

use crate::consts::{
    retry_extra_wait, MAX_ADV_RETRIES, MAX_EFFICIENT_SIZE, MAX_HMU_RESENDS, MAX_PART_RESENDS,
    MAX_PROOF_KNOCKS, MAX_RETRIES, PART_RTX_TIMEOUT, STATUS_ADVERTISED, STATUS_AWAITING_PROOF,
    STATUS_COMPLETE, STATUS_FAILED,
};
use crate::hash::{expected_proof, map_hash, resource_hash};
use min_packet::resource::{pack_resource_hmu, ResourceAdvertisement, ResourceReq};
use min_packet::{COLLISION_GUARD_SIZE, HASHMAP_MAX_LEN, MAPHASH_LEN, RANDOM_HASH_SIZE};
use thiserror::Error;

/// `Resource.WINDOW_MAX` (=75) — used in `receiver_min_consecutive_
/// height` backoff (`Resource.py:1038`).
use crate::consts::WINDOW_MAX;

/// Ошибки отправки Resource.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SenderError {
    /// `metadata_size + len(data)` либо сегмент > `MAX_EFFICIENT_SIZE`
    /// — нужна сегментация (carry; R3 = один сегмент).
    #[error("resource exceeds single-segment limit (segmentation is carry)")]
    NeedsSegmentation,
    /// Коллизия `map_hash` в окне `COLLISION_GUARD_SIZE` — драйвер
    /// обязан повторить с новым `resource_random` (python `:457-460`).
    #[error("map_hash collision in guard window; retry with new resource_random")]
    MapHashCollision,
    /// `random`-срез не `RANDOM_HASH_SIZE` байт.
    #[error("random must be {RANDOM_HASH_SIZE} bytes")]
    BadRandom,
}

/// Один part отправителя (`Resource.py` `Packet(...,RESOURCE)`+`.pack`).
#[derive(Debug, Clone)]
struct SenderPart {
    /// Срез зашифрованного потока (= wire-данные RESOURCE-пакета).
    data: Vec<u8>,
    map_hash: [u8; MAPHASH_LEN],
    sent: bool,
    /// Serves after the first one (`RESOURCE-RESERVE-UNBOUNDED`), capped by
    /// [`MAX_PART_RESENDS`].
    resends: u32,
}

/// Исход `tick(now)` отправителя (driver-петля retry/timeout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxTick {
    /// Дедлайн не истёк либо был прогресс — ничего делать не нужно.
    Idle,
    /// `SIM-FIND-13-S3`: ни одного `REQ` с момента объявления —
    /// **advertisement потерян**, повторяем его (`MAX_ADV_RETRIES`,
    /// `Resource.py` `__advertise_job`/watchdog). Драйвер пере-упаковывает
    /// [`ResourceSender::advertisement`] и шлёт `context=RESOURCE_ADV`.
    ///
    /// Без этого одна потеря маленького ADV убивала всю передачу: receiver'а
    /// не существует (он рождается ИЗ advertisement'а), поэтому пере-просить
    /// дыру некому — сторона получателя даже не знает, что ей что-то шлют.
    Readvertise,
    /// `PKT-F1`: все part'ы отправлены, proof молчит — **стучим** повтором
    /// последнего part'а (`context=RESOURCE`). Приёмник, доживший в TIME_WAIT
    /// ([`crate::consts::PROOF_ECHO_TIME_WAIT`]), ответит повторным
    /// `RESOURCE_PRF`.
    ///
    /// Почему именно part, а не пере-объявление: стук обязан быть **инертен**
    /// для того, кого уже нет. Повтор ADV поднял бы у получателя нового
    /// приёмника и заново прогнал ВЕСЬ ресурс; лишний part не совпадает ни с
    /// чьим `map_hash` и умирает молча. Цена промаха — один part, а не
    /// передача целиком.
    KnockProof(Vec<u8>),
    /// `MAX_RETRIES` истекли без активности peer'а (молчит в
    /// `AWAITING_PROOF` — потерян proof/part, receiver мёртв) → отправка
    /// провалена. Драйвер шлёт `RESOURCE_ICL` (hash), эмитит `Failed`,
    /// удаляет отправитель. Снимает вечный hang в `AWAITING_PROOF`.
    Failed,
}

/// Действия после `on_request` — драйвер шлёт.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestActions {
    /// Part'ы к отправке (`context=RESOURCE`), по порядку запроса.
    pub parts: Vec<Vec<u8>>,
    /// `RESOURCE_HMU` payload when the receiver needs the continued map
    /// (`hash[32]+umsgpack([segment,hashmap])`) and the segment is still under
    /// its cap [`MAX_HMU_RESENDS`].
    pub hmu: Option<Vec<u8>>,
    /// Все part'ы отправлены → перешли в `AWAITING_PROOF`.
    pub awaiting_proof: bool,
}

/// Sans-io отправитель одного Resource-сегмента.
#[derive(Debug, Clone)]
pub struct ResourceSender {
    hash: Vec<u8>,
    expected_proof: Vec<u8>,
    /// Полный hashmap (concat всех `map_hash`, `n*MAPHASH_LEN` байт).
    hashmap: Vec<u8>,
    parts: Vec<SenderPart>,
    sent_parts: usize,
    receiver_min_consecutive_height: usize,
    /// `RESOURCE-HMU-RESERVE-UNBOUNDED`: the highest
    /// `receiver_min_consecutive_height` ever set. The height itself moves
    /// both ways, as in python-rns; the fuse counts only a rise above this
    /// mark as progress, never a return to ground already covered.
    height_high_water: usize,
    /// `RESOURCE-SENDER-FUSE-KILLS-HONEST-UNDER-LOSS`: the highest index of
    /// the lowest part a REQ has asked for. An honest receiver asks from its
    /// first missing slot (`request_inner`), so this floor rises exactly when
    /// the receiver has stored the part below it — progress the sender cannot
    /// see otherwise, because the part that closed the gap was a re-serve.
    /// A high-water mark, like [`Self::height_high_water`], so a peer can
    /// raise it at most once per part.
    floor_high_water: usize,
    /// `RESOURCE-HMU-RESERVE-UNBOUNDED`: HMU serves per hashmap segment,
    /// capped by `1 + MAX_HMU_RESENDS`.
    hmu_serves: Vec<u32>,
    status: u8,
    /// Дедлайн следующего `tick`-чека (с, абсолют `now`). `None` до
    /// первого `tick`.
    tick_deadline: Option<f64>,
    /// Последовательные retry-окна без активности peer'а (cap
    /// `MAX_RETRIES`).
    tick_retries: u32,
    /// Снимок `progress_marker` на момент установки `tick_deadline`.
    tick_marker: u64,
    /// Монотонный маркер: +1 на каждый `on_request` (peer жив/просит).
    /// Растёт ⇒ передача активна; замер ⇒ peer молчит.
    progress_marker: u64,
    /// `SIM-FIND-13-S3`: сколько раз повторяли advertisement (cap
    /// [`MAX_ADV_RETRIES`]). Счётчик отдельный от `tick_retries`: молчание ДО
    /// первого `REQ` означает «меня не услышали» и лечится повтором ADV, а
    /// молчание ПОСЛЕ — «receiver умер» и лечится только отказом.
    adv_retries: u32,
    /// Само advertisement — чтобы повторить его, не собирая заново.
    advertisement: ResourceAdvertisement,
    /// `PKT-F1`: сколько раз уже постучали в `AWAITING_PROOF` (cap
    /// [`Self::proof_knock_cap`]). Счётчик отдельный от `tick_retries`, потому
    /// что стук НЕ меняет момент отказа: он ездит внутри тех же окон тишины.
    proof_knocks: u32,
    /// `PKT-F1`: потолок стуков. Default [`MAX_PROOF_KNOCKS`]; `0` полностью
    /// выключает механизм (контрфакт-рука замера и аварийный тумблер для
    /// сцен, ограниченных эфиром).
    proof_knock_cap: u32,
    /// RNS-C2-S3b: part-rtx-таймаут (с). Default [`PART_RTX_TIMEOUT`]
    /// (консервативный ASSUMED_RTT); драйвер переопределяет из измеренного
    /// link-RTT через [`ResourceSender::set_part_rtx_timeout`].
    part_rtx_timeout: f64,
}

impl ResourceSender {
    /// `__init__`-initiator (`:384-478`) + `ResourceAdvertisement`
    /// (`:1278-1355`). Возвращает `(sender, advertisement)`. `encrypt`
    /// = шов link-encrypt (sans-io: XChaCha20 keystream в драйвере; тождество в
    /// round-trip-тестах с R2 identity-decrypt). `auto_compress`+
    /// `compressed_data` — драйвер уже решил/сжал (мы лишь ставим
    /// флаг `c` и префикс): передаётся итоговый `payload_stream`
    /// (compressed либо raw) + флаг `compressed`.
    #[allow(clippy::too_many_arguments)]
    pub fn new<F>(
        original: &[u8],
        payload_stream: &[u8],
        compressed: bool,
        prefix_random: &[u8],
        resource_random: &[u8],
        sdu: usize,
        request_id: Option<Vec<u8>>,
        encrypt: F,
    ) -> Result<(Self, ResourceAdvertisement), SenderError>
    where
        F: FnOnce(&[u8]) -> Vec<u8>,
    {
        if prefix_random.len() != RANDOM_HASH_SIZE || resource_random.len() != RANDOM_HASH_SIZE {
            return Err(SenderError::BadRandom);
        }
        if original.len() > MAX_EFFICIENT_SIZE {
            return Err(SenderError::NeedsSegmentation);
        }

        // self.data = prefix_random[:4] + (compressed|raw); затем encrypt.
        let mut pre = Vec::with_capacity(RANDOM_HASH_SIZE + payload_stream.len());
        pre.extend_from_slice(prefix_random);
        pre.extend_from_slice(payload_stream);
        let stream = encrypt(&pre);

        let size = stream.len();
        let total_parts = size.div_ceil(sdu);

        // hash/proof над ОРИГИНАЛЬНЫМ payload (`:441-443`).
        let hash = resource_hash(original, resource_random).to_vec();
        let exp_proof = expected_proof(original, &hash).to_vec();

        // hashmap: map_hash каждого sdu-среза ШИФРОТЕКСТА + collision-guard.
        let mut parts = Vec::with_capacity(total_parts);
        let mut hashmap = Vec::with_capacity(total_parts * MAPHASH_LEN);
        let mut guard: std::collections::VecDeque<[u8; MAPHASH_LEN]> =
            std::collections::VecDeque::new();
        for i in 0..total_parts {
            let chunk = stream[i * sdu..((i + 1) * sdu).min(size)].to_vec();
            let mh = map_hash(&chunk, resource_random);
            if guard.contains(&mh) {
                return Err(SenderError::MapHashCollision);
            }
            guard.push_back(mh);
            if guard.len() > COLLISION_GUARD_SIZE {
                guard.pop_front();
            }
            hashmap.extend_from_slice(&mh);
            parts.push(SenderPart {
                data: chunk,
                map_hash: mh,
                sent: false,
                resends: 0,
            });
        }

        let adv = ResourceAdvertisement {
            t: size as u64,
            d: original.len() as u64,
            n: total_parts as u64,
            h: hash.clone(),
            r: resource_random.to_vec(),
            o: hash.clone(), // original_hash == hash (один сегмент)
            i: 1,
            l: 1,
            q: request_id,
            f: min_packet::resource::compose_adv_flags(
                true,       // e: encrypted (Resource всегда encrypt)
                compressed, // c
                false,      // s: split (один сегмент)
                false,      // u: is_request — выставит драйвер при q
                false,      // p: is_response
                false,      // x: has_metadata (carry; R3 без metadata)
            ),
            m: hashmap.clone(),
        };

        Ok((
            ResourceSender {
                hash,
                expected_proof: exp_proof,
                hashmap,
                parts,
                sent_parts: 0,
                receiver_min_consecutive_height: 0,
                height_high_water: 0,
                floor_high_water: 0,
                hmu_serves: vec![0; total_parts.div_ceil(HASHMAP_MAX_LEN)],
                status: STATUS_ADVERTISED,
                tick_deadline: None,
                tick_retries: 0,
                tick_marker: 0,
                progress_marker: 0,
                part_rtx_timeout: PART_RTX_TIMEOUT,
                adv_retries: 0,
                advertisement: adv.clone(),
                proof_knocks: 0,
                proof_knock_cap: MAX_PROOF_KNOCKS,
            },
            adv,
        ))
    }

    /// `SIM-FIND-13-S3`: advertisement этой передачи — для повтора по
    /// [`TxTick::Readvertise`]. Упаковку оставляем драйверу: сегментный индекс
    /// (`pack(0)`) — его решение, и дублировать его здесь значило бы иметь два
    /// места, где он выбирается.
    pub fn advertisement(&self) -> &ResourceAdvertisement {
        &self.advertisement
    }

    /// RNS-C2-S3b: переопределить part-rtx-таймаут (с) из измеренного link-RTT
    /// (драйвер зовёт сразу после `new`, см. [`crate::consts::
    /// part_rtx_timeout_for_rtt`]). Без вызова — консервативный default.
    ///
    /// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: зажимается ЗДЕСЬ, а не
    /// только в выводе из RTT — величина приезжает от пира (`LRRTT`), а
    /// голое присваивание обходило зажим одним вызовом сеттера.
    pub fn set_part_rtx_timeout(&mut self, timeout: f64) {
        self.part_rtx_timeout = crate::consts::clamp_part_rtx_timeout(timeout);
    }

    /// `PKT-F1`: переопределить потолок стуков (см. [`Self::proof_knock_cap`]).
    /// `0` — механизм выключен целиком.
    pub fn set_proof_knock_cap(&mut self, cap: u32) {
        self.proof_knock_cap = cap;
    }

    /// `request(request_data)` (`:982-1074`): отдать запрошенные
    /// part'ы (по `map_hash` в окне `[rmch .. rmch+COLLISION_GUARD]`),
    /// при `wants_more_hashmap` — HMU следующего сегмента карты;
    /// все part'ы отправлены → `AWAITING_PROOF`.
    ///
    /// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`. Здесь два разных предохранителя, и
    /// раньше не было ни одного:
    ///
    /// 1. **Ответ ограничен окном приёмника, а не guard-полосой.** Честный
    ///    приёмник просит не больше своего окна ([`crate::receiver::ResourceReceiver`]
    ///    `request_inner`: выход по `i >= self.window`, а `window` зажат
    ///    [`WINDOW_MAX`] = 75). Перебор же шёл по всей полосе
    ///    `COLLISION_GUARD_SIZE` = 224, то есть один REQ мог вытянуть 224
    ///    part'а — 92 736 Б ответа на 929 Б запроса (замер бэклога, 99.8×).
    /// 2. **Повтор REQ больше не считается прогрессом.** `progress_marker`
    ///    рос на КАЖДЫЙ REQ, а `tick` сбрасывает `tick_retries` при его
    ///    росте, — то есть повтором одного и того же REQ отменялся
    ///    предохранитель [`MAX_RETRIES`], и передача жила в эфире весь
    ///    горизонт наблюдения. Прогресс теперь = ДВИЖЕНИЕ состояния: новый
    ///    отданный part либо подъём `receiver_min_consecutive_height` выше
    ///    прежнего максимума (см. `RESOURCE-HMU-RESERVE-UNBOUNDED` ниже).
    ///    Повторный REQ по-прежнему обслуживается (это штатный путь
    ///    восстановления потери), но часы отказа он больше не переводит.
    ///
    /// `RESOURCE-RESERVE-UNBOUNDED` adds the third one: **a per-part count of
    /// re-serves**, capped by [`MAX_PART_RESENDS`]. Point 2 bounds replays in
    /// TIME (silence windows), not in number: inside one window every replay
    /// was served in full. The count is what bounds egress; its value is the
    /// honest receiver's own retry fuse (derivation at the constant).
    ///
    /// `RESOURCE-HMU-RESERVE-UNBOUNDED` closes the same two holes for HMU,
    /// and needs both halves, because each closes only one:
    /// - TIME: `last_map_hash` moves the height both ways (python-rns
    ///   `Resource.py:1038`, kept), and ANY move counted as progress, so
    ///   alternating two values kept the fuse disarmed indefinitely. Progress
    ///   is now a rise above the height's high-water mark; honest heights only
    ///   rise, so honest progress is unchanged.
    /// - NUMBER: every such REQ got an HMU. Each segment is now served at most
    ///   `1 + MAX_HMU_RESENDS` times (derivation at the constant).
    ///
    /// `RESOURCE-SENDER-FUSE-KILLS-HONEST-UNDER-LOSS` adds a third kind of
    /// progress: a rise of the REQ's floor (its lowest requested part) above
    /// its high-water mark. Under loss the receiver closes a gap with a
    /// re-served part — progress for it, silence for the sender — and the
    /// next REQ starts one slot higher; that rise is the only trace of it the
    /// sender gets. python-rns needs no such signal: it re-arms on every REQ
    /// (`Resource.py:992`), which is exactly the replay hole closed above. A
    /// high-water mark keeps the replay protection: a peer raises the floor
    /// at most once per part, so the lifetime it can buy stays O(parts)
    /// windows, the class the "new part" and "height" signals already have,
    /// and egress stays bounded by the caps.
    pub fn on_request(&mut self, req: &ResourceReq) -> RequestActions {
        let mut actions = RequestActions::default();
        // AUDIT-4: `FAILED` is terminal too — the driver has already reported
        // `Failed` upward, and a late REQ must not set the transfer going again.
        if self.status == STATUS_COMPLETE || self.status == STATUS_FAILED {
            return actions;
        }
        self.status = crate::consts::STATUS_TRANSFERRING;
        let sent_before = self.sent_parts;

        // requested map_hashes (`:1004-1006`), не больше окна приёмника.
        let req_mh: Vec<[u8; MAPHASH_LEN]> = req
            .requested_hashes
            .chunks_exact(MAPHASH_LEN)
            .take(WINDOW_MAX)
            .map(|c| {
                let mut a = [0u8; MAPHASH_LEN];
                a.copy_from_slice(c);
                a
            })
            .collect();

        let search_start = self.receiver_min_consecutive_height;
        let search_end = (search_start + COLLISION_GUARD_SIZE).min(self.parts.len());
        let floor = (search_start..search_end).find(|&i| req_mh.contains(&self.parts[i].map_hash));
        let floor_rose = floor.is_some_and(|f| f > self.floor_high_water);
        if let Some(f) = floor.filter(|_| floor_rose) {
            self.floor_high_water = f;
        }
        for idx in search_start..search_end {
            let part = &mut self.parts[idx];
            if req_mh.contains(&part.map_hash) {
                if !part.sent {
                    part.sent = true;
                    self.sent_parts += 1;
                } else if part.resends < MAX_PART_RESENDS {
                    part.resends += 1;
                } else {
                    // Past its cap: this part only; the rest of the REQ is served.
                    continue;
                }
                actions.parts.push(part.data.clone());
            }
        }

        // wants_more_hashmap → HMU (`:1027-1064`)
        if req.wants_more_hashmap {
            if let Some(lmh) = req.last_map_hash {
                let mut part_index = self.receiver_min_consecutive_height;
                let s_start = part_index;
                let s_end = (self.receiver_min_consecutive_height + COLLISION_GUARD_SIZE)
                    .min(self.parts.len());
                for idx in s_start..s_end {
                    part_index += 1;
                    if self.parts[idx].map_hash == lmh {
                        break;
                    }
                }
                self.receiver_min_consecutive_height = part_index.saturating_sub(1 + WINDOW_MAX);

                if part_index % HASHMAP_MAX_LEN == 0 {
                    let segment = part_index / HASHMAP_MAX_LEN;
                    // A segment past the map has nothing to update (an honest
                    // receiver never asks for one), and a segment past its cap
                    // gets no HMU.
                    if let Some(serves) = self.hmu_serves.get_mut(segment) {
                        if *serves <= MAX_HMU_RESENDS {
                            *serves += 1;
                            let hstart = segment * HASHMAP_MAX_LEN;
                            let hend = ((segment + 1) * HASHMAP_MAX_LEN).min(self.parts.len());
                            let slice = &self.hashmap[hstart * MAPHASH_LEN..hend * MAPHASH_LEN];
                            actions.hmu =
                                Some(pack_resource_hmu(&self.hash, segment as u64, slice));
                        }
                    }
                }
                // part_index % HASHMAP_MAX_LEN != 0 → python: sequencing
                // error → cancel. Здесь: не шлём HMU (драйвер увидит
                // таймаут). Корректный handshake всегда кратен HML.
            }
        }

        if self.sent_parts == self.parts.len() {
            self.status = STATUS_AWAITING_PROOF;
            actions.awaiting_proof = true;
        }
        // Progress marker for the tick watchdog — only when the state moved on:
        // a new part, a height above any reached before, or a request floor
        // above any reached before (the receiver stored a re-served part).
        let height_rose = self.receiver_min_consecutive_height > self.height_high_water;
        if height_rose {
            self.height_high_water = self.receiver_min_consecutive_height;
        }
        if self.sent_parts > sent_before || height_rose || floor_rose {
            self.progress_marker += 1;
        }
        actions
    }

    /// `validate_proof(proof_data)` (`:782-797`): `len==64` ∧
    /// `proof_data[32:] == expected_proof` → COMPLETE.
    ///
    /// AUDIT-4: a proof after `FAILED` is not taken, and the comparison is
    /// constant-time.
    pub fn on_proof(&mut self, proof_data: &[u8]) -> bool {
        if self.status == STATUS_FAILED {
            return false;
        }
        if proof_data.len() == 64 && min_crypto::ct_eq(&proof_data[32..], &self.expected_proof[..])
        {
            self.status = STATUS_COMPLETE;
            true
        } else {
            false
        }
    }

    /// Завершён ли transfer (proof принят).
    pub fn is_complete(&self) -> bool {
        self.status == STATUS_COMPLETE
    }

    /// Провалена ли отправка (tick-watchdog исчерпал retry).
    pub fn is_failed(&self) -> bool {
        self.status == STATUS_FAILED
    }

    /// Driver-петля retry/timeout отправителя (faithful-bounded port
    /// watchdog `Resource.py`). Драйвер зовёт периодически.
    ///
    /// Восстановление потерянных part'ов делает receiver (его REQ
    /// пере-просит дыру, `on_request` ре-шлёт уже-`sent` part'ы). Роль
    /// sender-tick'а — НЕ висеть вечно: если peer перестал слать REQ
    /// (потерян финальный proof и receiver мёртв, либо receiver сдался),
    /// `progress_marker` замирает → после `MAX_RETRIES` окон fail.
    ///
    /// `PKT-F1`: молчание в `AWAITING_PROOF` имеет ДВЕ причины, и раньше обе
    /// лечились одним отказом через 96 с. Первые [`MAX_PROOF_KNOCKS`] окон
    /// теперь дают [`TxTick::KnockProof`] — дешёвую проверку гипотезы «данные
    /// дошли, потерян только proof». Момент отказа при этом НЕ сдвинут: стук
    /// ездит внутри тех же окон `tick_retries`, поэтому единственная дельта
    /// механизма — сами стуки (чистый контрфакт).
    pub fn tick(&mut self, now: f64) -> TxTick {
        if self.status == STATUS_COMPLETE || self.status == STATUS_FAILED {
            return TxTick::Idle;
        }
        let Some(deadline) = self.tick_deadline else {
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            self.tick_marker = self.progress_marker;
            return TxTick::Idle;
        };
        if now < deadline {
            return TxTick::Idle;
        }
        if self.progress_marker > self.tick_marker {
            // peer слал REQ с прошлого дедлайна — передача активна.
            self.tick_marker = self.progress_marker;
            self.tick_retries = 0;
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            return TxTick::Idle;
        }
        // SIM-FIND-13-S3: ни одного REQ за всё время (`status` так и остался
        // `ADVERTISED`) ⇒ до получателя не дошло само объявление. Пере-просить
        // его некому: receiver рождается из advertisement'а, и пока его нет,
        // ARQ Resource'а не существует. Повторяем ADV, как `Resource.py`.
        if self.status == STATUS_ADVERTISED {
            self.adv_retries += 1;
            if self.adv_retries > MAX_ADV_RETRIES {
                self.status = STATUS_FAILED;
                return TxTick::Failed;
            }
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            self.tick_marker = self.progress_marker;
            return TxTick::Readvertise;
        }
        self.tick_retries += 1;
        if self.tick_retries > MAX_RETRIES {
            self.status = STATUS_FAILED;
            return TxTick::Failed;
        }
        // `RES-SENDER-WINDOWS-CONSTANT-TOO`: окно каждой следующей безответной
        // попытки длиннее предыдущей на `PER_RETRY_DELAY` — та же добавка, что
        // у приёмника (`receiver.rs`, `RES-RETRY-NO-BACKOFF`). У RNS на этой
        // стороне откат оплачен одной суммой в горизонте ожидания
        // (`Resource.py:631-632`: `max_wait = rtt*timeout_factor*max_retries +
        // sender_grace_time + max_extra_wait`); мы ждём окнами, поэтому та же
        // сумма раскладывается по ним слагаемыми — итог совпадает с
        // `MAX_EXTRA_WAIT`, из которого уже выведен `MAX_PART_RTX_TIMEOUT`,
        // так что весь цикл по-прежнему укладывается до смерти Link'а.
        // Ветка `STATUS_ADVERTISED` выше отката НЕ получает намеренно: у RNS
        // окно повтора объявления константно (`Resource.py:576`,
        // `adv_sent + timeout + PROCESSING_GRACE`).
        self.tick_deadline =
            Some(now + self.part_rtx_timeout + retry_extra_wait(self.tick_retries));
        self.tick_marker = self.progress_marker;
        // PKT-F1: part'ы отданы целиком, а подтверждения нет. Стучим последним
        // part'ом — приёмник в TIME_WAIT пере-шлёт proof, мёртвый промолчит.
        if self.status == STATUS_AWAITING_PROOF && self.proof_knocks < self.proof_knock_cap {
            if let Some(last) = self.parts.last() {
                self.proof_knocks += 1;
                return TxTick::KnockProof(last.data.clone());
            }
        }
        TxTick::Idle
    }

    /// Прогресс отправки `[0.0,1.0]` (`get_segment_progress` initiator).
    pub fn progress(&self) -> f64 {
        if self.parts.is_empty() {
            return 1.0;
        }
        (self.sent_parts as f64 / self.parts.len() as f64).min(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver};
    use min_packet::resource::unpack_resource_req;

    fn identity(b: &[u8]) -> Vec<u8> {
        b.to_vec()
    }

    /// Sans-io sender↔R2-receiver сквозной round-trip (паттерн
    /// Buffer 60 KB). Драйвер-петля: receiver REQ → sender parts/HMU
    /// → receiver parts/HMU → … → assemble → proof → sender COMPLETE.
    fn roundtrip(payload: &[u8], compressed: bool, stream: &[u8]) {
        let sdu = crate::consts::SDU; // рабочий sdu Min↔Min Link
        let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
        // collision-guard: подбор resource_random (driver-retry, как
        // python regenerate `:457-460`) — детерминированно.
        let mut sender = None;
        let mut adv = None;
        for seed in 0u8..16 {
            let rr = [seed, 0x5A, 0xC3, 0x0F];
            match ResourceSender::new(
                payload, stream, compressed, &prefix_r, &rr, sdu, None, identity,
            ) {
                Ok((s, a)) => {
                    sender = Some(s);
                    adv = Some(a);
                    break;
                }
                Err(SenderError::MapHashCollision) => continue,
                Err(e) => panic!("sender::new: {e:?}"),
            }
        }
        let mut sender = sender.expect("no collision-free resource_random in 16 tries");
        let adv = adv.unwrap();

        // Faithful wire-путь: advertisement едет как `pack(0)` (только
        // сегмент-0 hashmap = первые HASHMAP_MAX_LEN хешей) → `unpack`
        // → `accept`. Это И тестит R1-кодек end-to-end, И запускает
        // реальный HMU-continuation handshake (получатель НЕ имеет всю
        // карту сразу). Передавать in-memory `adv` (m=полный) было бы
        // нереалистично и маскировало бы HMU-путь.
        let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
        let mut rx = ResourceReceiver::accept(&wire, sdu).expect("accept");

        let mut assembled = None;
        for _round in 0..2_000_000 {
            let Some(req_bytes) = rx.take_request() else {
                break;
            };
            let req = unpack_resource_req(&req_bytes).expect("decode REQ");
            let act = sender.on_request(&req);
            if let Some(hmu) = &act.hmu {
                // драйвер: unpack HMU → receiver.on_hashmap_update
                let (_h, seg, hm) = min_packet::resource::unpack_resource_hmu(hmu).expect("hmu");
                rx.on_hashmap_update(seg, &hm);
            }
            let mut ready = false;
            for p in &act.parts {
                if rx.on_part(p) == PartOutcome::ReadyToAssemble {
                    ready = true;
                }
            }
            if ready {
                match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                    AssembleOutcome::Complete(a) => {
                        assembled = Some(a);
                        break;
                    }
                    AssembleOutcome::Corrupt => panic!("corrupt round-trip"),
                }
            }
        }
        let a = assembled.expect("transfer не сошёлся (петля исчерпана)");
        assert_eq!(a.data, payload, "round-trip payload byte-exact");
        // proof → sender COMPLETE
        assert!(sender.on_proof(&a.proof_payload), "proof must validate");
        assert!(sender.is_complete());
        assert_eq!(sender.progress(), 1.0);
    }

    #[test]
    fn roundtrip_small_single_adv() {
        let payload: Vec<u8> = (0..500u32).map(|x| (x % 251) as u8).collect();
        roundtrip(&payload, false, &payload);
    }

    #[test]
    fn roundtrip_1mb_hmu_continuation() {
        // 1 MB → ~2433 part'а ≫ HASHMAP_MAX_LEN(74) ⇒ десятки HMU-
        // continuation'ов (advisor: «internal round-trip 1 MB,
        // паттерн Buffer 60 KB»). LCG-«случайный» payload (несжимаемо,
        // одна логич. секция, ≤ MAX_EFFICIENT_SIZE).
        let mut payload = vec![0u8; 1_000_000];
        let mut s: u32 = 0x12345678;
        for b in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (s >> 24) as u8;
        }
        roundtrip(&payload, false, &payload);
    }

    /// RESOURCE-RETRY: peer молчит (нет ни одного REQ / потерян proof) →
    /// `tick` исчерпывает `MAX_RETRIES` и помечает отправку проваленной
    /// (`TxTick::Failed` + `is_failed`). Снимает вечный hang
    /// `AWAITING_PROOF`.
    #[test]
    fn sender_tick_fails_when_peer_silent() {
        let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
        let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
        let mut sender = None;
        for seed in 0u8..16 {
            let rr = [seed, 0x5A, 0xC3, 0x0F];
            if let Ok((s, _a)) = ResourceSender::new(
                &payload,
                &payload,
                false,
                &prefix_r,
                &rr,
                crate::consts::SDU,
                None,
                identity,
            ) {
                sender = Some(s);
                break;
            }
        }
        let mut sender = sender.expect("collision-free sender");
        let mut now = 0.0;
        let mut failed = false;
        for _ in 0..(crate::consts::MAX_RETRIES as usize + 3) {
            if sender.tick(now) == TxTick::Failed {
                failed = true;
                break;
            }
            now += crate::consts::PART_RTX_TIMEOUT + 0.5;
        }
        assert!(failed, "sender обязан провалиться при молчащем peer'е");
        assert!(sender.is_failed());
        // Идемпотентность: дальнейший tick остаётся Idle (не повторный Failed).
        assert_eq!(sender.tick(now + 100.0), TxTick::Idle);
    }

    /// AUDIT-4: `FAILED` is terminal. A late REQ does not revive the
    /// transfer (the driver already reported `Failed` upward), and a late
    /// proof does not turn it into `COMPLETE`.
    #[test]
    fn a_failed_sender_stays_failed() {
        let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
        let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
        let mut sender = (0u8..16)
            .find_map(|seed| {
                ResourceSender::new(
                    &payload,
                    &payload,
                    false,
                    &prefix_r,
                    &[seed, 0x5A, 0xC3, 0x0F],
                    crate::consts::SDU,
                    None,
                    identity,
                )
                .ok()
                .map(|(s, _a)| s)
            })
            .expect("collision-free sender");
        let mut now = 0.0;
        while sender.tick(now) != TxTick::Failed {
            now += crate::consts::PART_RTX_TIMEOUT + 0.5;
        }
        let req = min_packet::resource::ResourceReq {
            wants_more_hashmap: false,
            last_map_hash: None,
            hash: sender.hash.clone(),
            requested_hashes: sender.parts[0].map_hash.to_vec(),
        };
        let actions = sender.on_request(&req);
        assert!(actions.parts.is_empty(), "a failed transfer serves nothing");
        assert!(sender.is_failed());
        let mut proof = vec![0u8; 32];
        proof.extend_from_slice(&sender.expected_proof);
        assert!(!sender.on_proof(&proof));
        assert!(sender.is_failed());
        assert!(!sender.is_complete());
    }

    /// Многочастная сцена: sender + принявший объявление receiver.
    /// Payload заведомо больше окна, поэтому после первого REQ остаются
    /// неотданные part'ы (передача НЕ уходит в `AWAITING_PROOF`).
    fn multipart_scene() -> (ResourceSender, ResourceReceiver) {
        use min_packet::resource::ResourceAdvertisement;
        // >= COLLISION_GUARD_SIZE part'ов: сцена обязана дотянуться до
        // guard-полосы, иначе потолок окна нечем различать.
        let mut payload = vec![0u8; 130_000];
        let mut st: u32 = 0x0C0FFEE1;
        for b in payload.iter_mut() {
            st = st.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (st >> 24) as u8;
        }
        let mut built = None;
        for seed in 0u8..16 {
            if let Ok(pair) = ResourceSender::new(
                &payload,
                &payload,
                false,
                &[0xA1, 0xA2, 0xA3, 0xA4],
                &[seed, 0x5A, 0xC3, 0x0F],
                crate::consts::SDU,
                None,
                identity,
            ) {
                built = Some(pair);
                break;
            }
        }
        let (sender, adv) = built.expect("collision-free sender");
        let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
        let rx = ResourceReceiver::accept(&wire, crate::consts::SDU).expect("accept");
        (sender, rx)
    }

    /// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`, первая половина: **повтор одного и
    /// того же REQ больше не переводит часы отказа.**
    ///
    /// Раньше `progress_marker` рос на каждый REQ, `tick` видел рост и обнулял
    /// `tick_retries` ⇒ повтором REQ отменялся предохранитель `MAX_RETRIES`, и
    /// отправитель жил (и отвечал part'ами) неограниченно долго.
    ///
    /// Контрольная рука ниже — приёмник, который ДВИГАЕТСЯ: он обязан
    /// пережить тот же горизонт, иначе тест сторожил бы «любую активность»,
    /// а не «отсутствие прогресса».
    #[test]
    fn a_replayed_request_no_longer_disarms_the_retry_fuse() {
        let (mut sender, mut rx) = multipart_scene();
        let req_bytes = rx.take_request().expect("первый REQ");
        let req = unpack_resource_req(&req_bytes).expect("decode REQ");

        // Первый REQ — настоящий прогресс: part'ы уходят впервые.
        let first = sender.on_request(&req);
        assert!(!first.parts.is_empty(), "первый REQ обязан отдать part'ы");
        assert!(!first.awaiting_proof, "ресурс отдан не целиком");

        // Дальше — БАЙТ-В-БАЙТ тот же REQ каждое окно тишины.
        let mut now = 0.0f64;
        let mut replays = 0usize;
        let mut replay_egress = 0usize;
        let mut failed = false;
        for _ in 0..(MAX_RETRIES as usize + 4) {
            let act = sender.on_request(&req);
            replays += 1;
            replay_egress += act.parts.iter().map(|p| p.len()).sum::<usize>();
            if sender.tick(now) == TxTick::Failed {
                failed = true;
                break;
            }
            // Окно тишины растёт (`RES-SENDER-WINDOWS-CONSTANT-TOO`), поэтому
            // шаг берётся по САМОМУ длинному окну цикла, а не по базовому:
            // с базовым тик перестал бы доходить до дедлайна с третьей попытки
            // и рука краснела бы на своей же сетке, а не на предохранителе.
            now += PART_RTX_TIMEOUT + retry_extra_wait(MAX_RETRIES) + 0.5;
        }
        assert!(
            failed,
            "повтор REQ обязан оставить предохранитель взведённым              (повторов {replays}, до {now} с)"
        );
        assert!(
            replays >= MAX_RETRIES as usize,
            "справка об исполнении: путь пройден {replays} раз, а не пропущен"
        );
        // Усиление осталось (ARQ такой по природе), но оно ОГРАНИЧЕНО
        // горизонтом отказа, а не бесконечно.
        assert!(
            replay_egress > 0,
            "повтор по-прежнему обслуживается: это штатное восстановление потери"
        );

        // ── Контрольная рука: приёмник, который двигается, живёт дальше. ──
        let (mut sender, mut rx) = multipart_scene();
        let mut now = 0.0f64;
        let mut rounds = 0usize;
        for _ in 0..(MAX_RETRIES as usize + 4) {
            let Some(bytes) = rx.take_request() else {
                break;
            };
            let req = unpack_resource_req(&bytes).expect("decode REQ");
            let act = sender.on_request(&req);
            for p in &act.parts {
                rx.on_part(p);
            }
            if let Some(hmu) = act.hmu {
                let (_h, seg, map) =
                    min_packet::resource::unpack_resource_hmu(&hmu).expect("decode HMU");
                rx.on_hashmap_update(seg, &map);
            }
            rounds += 1;
            assert_ne!(
                sender.tick(now),
                TxTick::Failed,
                "живая передача не имеет права упасть на {now} с (раунд {rounds})"
            );
            now += PART_RTX_TIMEOUT + 0.5;
            if act.awaiting_proof {
                break;
            }
        }
        assert!(
            rounds >= 2,
            "справка об исполнении: контрольная рука прошла {rounds} раундов"
        );
    }

    /// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`, вторая половина: **ответ на один
    /// REQ ограничен окном приёмника, а не guard-полосой.**
    ///
    /// Замер бэклога: 929 Б REQ → 92 736 Б ответа = 224 part'а, вся полоса
    /// `COLLISION_GUARD_SIZE`. Честный приёмник столько не просит никогда —
    /// его окно зажато `WINDOW_MAX` = 75.
    #[test]
    fn one_request_cannot_pull_more_than_the_window() {
        let (mut sender, _rx) = multipart_scene();

        // Враждебный REQ: вся guard-полоса разом. Хеши берём из собственной
        // карты отправителя — иначе запрос не совпал бы ни с чем и сцена
        // ничего не различала бы.
        let greedy: Vec<u8> = sender.hashmap[..COLLISION_GUARD_SIZE * MAPHASH_LEN].to_vec();
        let asked = greedy.len() / MAPHASH_LEN;
        assert_eq!(asked, COLLISION_GUARD_SIZE, "сцена: просим всю полосу");

        let act = sender.on_request(&ResourceReq {
            wants_more_hashmap: false,
            last_map_hash: None,
            hash: sender.hash.clone(),
            requested_hashes: greedy,
        });
        assert!(
            act.parts.len() <= WINDOW_MAX,
            "ответ {} part'ов на запрос {asked}: окно {WINDOW_MAX} не удержало",
            act.parts.len()
        );
        assert_eq!(
            act.parts.len(),
            WINDOW_MAX,
            "и он обязан быть ровно окном: меньше значило бы, что сцена              не дотянулась до потолка"
        );
        // Различитель: до правки тот же запрос вытягивал всю полосу. Проверка
        // компайл-таймовая — величины константны, и рука без неравенства не
        // сторожила бы ничего.
        const _: () = assert!(COLLISION_GUARD_SIZE > WINDOW_MAX);
    }

    /// Отправитель, отдавший ВСЕ part'ы (`AWAITING_PROOF`), с потолком стуков
    /// `cap`. Один part (payload < SDU) — коллизия `map_hash` невозможна,
    /// поэтому `resource_random` фиксирован.
    fn sender_awaiting_proof(cap: u32) -> ResourceSender {
        use min_packet::resource::ResourceAdvertisement;
        let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
        let (mut sender, adv) = ResourceSender::new(
            &payload,
            &payload,
            false,
            &[0xA1, 0xA2, 0xA3, 0xA4],
            &[0x11, 0x5A, 0xC3, 0x0F],
            crate::consts::SDU,
            None,
            identity,
        )
        .expect("sender::new");
        sender.set_proof_knock_cap(cap);
        let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
        let mut rx = ResourceReceiver::accept(&wire, crate::consts::SDU).expect("accept");
        let req = unpack_resource_req(&rx.take_request().expect("first REQ")).expect("decode REQ");
        let act = sender.on_request(&req);
        assert!(act.awaiting_proof, "один part ⇒ сразу AWAITING_PROOF");
        sender
    }

    /// `PKT-F1`: цена потерянного `RESOURCE_PRF` — и то, что стук её не меняет.
    ///
    /// Пин на ЧИСЛО, а не на «долго»: при драйвере с периодом
    /// `Resource.WATCHDOG_MAX_SLEEP` (1 с) отправитель, отдавший все part'ы,
    /// объявляет провал на **174 с**. Всё это время у получателя данные УЖЕ
    /// лежат.
    ///
    /// ⚠️ Число пересчитано, а не подправлено: до `RES-SENDER-WINDOWS-
    /// CONSTANT-TOO` окна тишины были константны и давали
    /// `(MAX_RETRIES+1) * PART_RTX_TIMEOUT` = 102 с; теперь каждое следующее
    /// длиннее на `PER_RETRY_DELAY`, и непрерывный идеал — `102 + MAX_EXTRA_WAIT`
    /// = 170 с. Замеренные 174 с — это идеал плюс округление до сетки
    /// драйвера: дедлайны нечётных попыток попадают на половину секунды, а тик
    /// ходит раз в секунду. Поэтому пин двойной: литерал-трипвайр и рамка
    /// `[идеал, идеал + MAX_RETRIES * WATCHDOG_MAX_SLEEP)`, объясняющая
    /// разницу. Ледж говорил «≈96 с» = `MAX_RETRIES * PART_RTX_TIMEOUT`, без
    /// первого окна.
    ///
    /// Вторая половина теста — инвариант контрфакта: стуки ездят ВНУТРИ тех же
    /// окон тишины, поэтому момент отказа обязан совпасть с рукой `cap = 0`.
    /// Если он разъедется, замер «включено vs выключено» будет мерить два
    /// изменения сразу.
    #[test]
    fn knocks_ride_inside_the_same_silence_windows() {
        /// Секунда отказа и число стуков по пути, при тике раз в секунду.
        fn death_at(cap: u32) -> (f64, usize) {
            let mut sender = sender_awaiting_proof(cap);
            let mut knocks = 0usize;
            let mut now = 0.0f64;
            for _ in 0..1000 {
                match sender.tick(now) {
                    TxTick::Failed => return (now, knocks),
                    TxTick::KnockProof(part) => {
                        assert!(!part.is_empty(), "стук — это part, а не пустышка");
                        knocks += 1;
                    }
                    TxTick::Readvertise => panic!("в AWAITING_PROOF повтор ADV бессмыслен"),
                    TxTick::Idle => {}
                }
                now += crate::consts::WATCHDOG_MAX_SLEEP;
            }
            panic!("отправитель не провалился за 1000 тиков");
        }

        let (off_at, off_knocks) = death_at(0);
        let (on_at, on_knocks) = death_at(crate::consts::MAX_PROOF_KNOCKS);

        assert_eq!(off_knocks, 0, "cap=0 — механизма нет вовсе (контрфакт)");
        assert_eq!(
            on_knocks,
            crate::consts::MAX_PROOF_KNOCKS as usize,
            "стуков ровно по потолку"
        );
        assert_eq!(
            on_at, off_at,
            "стук не имеет права сдвигать момент отказа — иначе замер мерит две правки"
        );
        let ideal = crate::consts::PART_RTX_TIMEOUT * (MAX_RETRIES + 1) as f64
            + crate::consts::MAX_EXTRA_WAIT;
        assert_eq!(ideal, 170.0, "непрерывный идеал: окна тишины плюс их откат");
        assert_eq!(off_at, 174.0, "цена одноразового proof'а на сетке драйвера");
        assert!(
            ideal <= off_at
                && off_at < ideal + MAX_RETRIES as f64 * crate::consts::WATCHDOG_MAX_SLEEP,
            "{off_at} обязано быть идеалом {ideal} плюс округление до сетки, не больше"
        );
    }

    /// `PKT-F1`: стук — это ПОСЛЕДНИЙ part, и он один и тот же от стука к
    /// стуку. Именно на этом стоит сторона получателя: она хранит `map_hash`
    /// ровно одного part'а, а не всю карту.
    #[test]
    fn knock_is_always_the_last_part() {
        let mut sender = sender_awaiting_proof(crate::consts::MAX_PROOF_KNOCKS);
        let expected = sender.parts.last().expect("part есть").data.clone();
        let mut now = 0.0f64;
        let mut seen = 0usize;
        while seen < crate::consts::MAX_PROOF_KNOCKS as usize {
            if let TxTick::KnockProof(part) = sender.tick(now) {
                assert_eq!(part, expected, "стучим последним part'ом");
                seen += 1;
            }
            now += crate::consts::WATCHDOG_MAX_SLEEP;
            assert!(now < 1000.0, "стуки не пришли");
        }
    }

    /// `RES-SENDER-WINDOWS-CONSTANT-TOO`: окна тишины ОТПРАВИТЕЛЯ растут —
    /// как у приёмника (`RES-RETRY-NO-BACKOFF`, `receiver.rs:883`).
    ///
    /// Замер идёт по МЕХАНИЗМУ (длина каждого окна), а не по суммарному
    /// моменту отказа: сумма зависит ещё и от сетки драйвера, и красная рука
    /// на ней не отличила бы «окна не растут» от «тик грубее окна».
    /// Стуки `PKT-F1` здесь — просто наблюдаемая метка начала окна: они
    /// ездят ВНУТРИ окон тишины и своих таймеров не имеют.
    ///
    /// ДО правки все три окна были `PART_RTX_TIMEOUT` = 6.0 с;
    /// ПОСЛЕ — 6.5 / 7.0 / 7.5 с.
    #[test]
    fn sender_silence_windows_back_off_like_the_receiver() {
        /// Шаг драйвера. Делит и [`crate::consts::PART_RTX_TIMEOUT`] (6.0), и
        /// [`crate::consts::PER_RETRY_DELAY`] (0.5) ⇒ тик попадает ровно на
        /// дедлайн, и замер не зависит от сетки.
        const STEP: f64 = 0.5;

        let mut sender = sender_awaiting_proof(crate::consts::MAX_PROOF_KNOCKS);
        let mut knock_at: Vec<f64> = Vec::new();
        let mut now = 0.0f64;
        let mut ticks = 0usize;
        while knock_at.len() < crate::consts::MAX_PROOF_KNOCKS as usize {
            if let TxTick::KnockProof(_) = sender.tick(now) {
                knock_at.push(now);
            }
            now += STEP;
            ticks += 1;
            assert!(ticks < 1000, "отправитель не отстучал за 1000 тиков");
        }
        assert_eq!(
            knock_at.len(),
            crate::consts::MAX_PROOF_KNOCKS as usize,
            "справка об исполнении: снято меток {} за {ticks} тиков",
            knock_at.len()
        );

        let windows: Vec<f64> = knock_at.windows(2).map(|w| w[1] - w[0]).collect();
        let expected: Vec<f64> = (1..crate::consts::MAX_PROOF_KNOCKS)
            .map(|r| crate::consts::PART_RTX_TIMEOUT + crate::consts::retry_extra_wait(r))
            .collect();
        assert_eq!(
            windows, expected,
            "каждое следующее окно длиннее предыдущего на PER_RETRY_DELAY"
        );
        // Контроль: константные окна дали бы ровно [6.0, 6.0, 6.0] — рука
        // обязана их различать, иначе она зеленела бы и до правки.
        assert_ne!(
            windows,
            vec![crate::consts::PART_RTX_TIMEOUT; windows.len()],
            "различитель жив: окна не константны"
        );
    }
}
