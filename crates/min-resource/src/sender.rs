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

use crate::consts::{MAX_EFFICIENT_SIZE, STATUS_ADVERTISED, STATUS_AWAITING_PROOF, STATUS_COMPLETE};
use crate::hash::{expected_proof, map_hash, resource_hash, resource_truncated_hash};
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
}

/// Действия после `on_request` — драйвер шлёт.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestActions {
    /// Part'ы к отправке (`context=RESOURCE`), по порядку запроса.
    pub parts: Vec<Vec<u8>>,
    /// `RESOURCE_HMU` payload, если получателю нужна продолженная
    /// карта (`hash[32]+umsgpack([segment,hashmap])`).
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
    status: u8,
}

impl ResourceSender {
    /// `__init__`-initiator (`:384-478`) + `ResourceAdvertisement`
    /// (`:1278-1355`). Возвращает `(sender, advertisement)`. `encrypt`
    /// = шов link-encrypt (sans-io: AES в драйвере; тождество в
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
        let _trunc = resource_truncated_hash(original, resource_random);
        let exp_proof = expected_proof(original, &hash).to_vec();

        // hashmap: map_hash каждого sdu-среза ШИФРОТЕКСТА + collision-guard.
        let mut parts = Vec::with_capacity(total_parts);
        let mut hashmap = Vec::with_capacity(total_parts * MAPHASH_LEN);
        let mut guard: std::collections::VecDeque<[u8; MAPHASH_LEN]> = std::collections::VecDeque::new();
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
                status: STATUS_ADVERTISED,
            },
            adv,
        ))
    }

    /// `request(request_data)` (`:982-1074`): отдать запрошенные
    /// part'ы (по `map_hash` в окне `[rmch .. rmch+COLLISION_GUARD]`),
    /// при `wants_more_hashmap` — HMU следующего сегмента карты;
    /// все part'ы отправлены → `AWAITING_PROOF`.
    pub fn on_request(&mut self, req: &ResourceReq) -> RequestActions {
        let mut actions = RequestActions::default();
        if self.status == STATUS_COMPLETE {
            return actions;
        }
        self.status = crate::consts::STATUS_TRANSFERRING;

        // requested map_hashes (`:1004-1006`)
        let req_mh: Vec<[u8; MAPHASH_LEN]> = req
            .requested_hashes
            .chunks_exact(MAPHASH_LEN)
            .map(|c| {
                let mut a = [0u8; MAPHASH_LEN];
                a.copy_from_slice(c);
                a
            })
            .collect();

        let search_start = self.receiver_min_consecutive_height;
        let search_end = (search_start + COLLISION_GUARD_SIZE).min(self.parts.len());
        for idx in search_start..search_end {
            let mh = self.parts[idx].map_hash;
            if req_mh.contains(&mh) {
                if !self.parts[idx].sent {
                    self.parts[idx].sent = true;
                    self.sent_parts += 1;
                }
                actions.parts.push(self.parts[idx].data.clone());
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
                self.receiver_min_consecutive_height =
                    part_index.saturating_sub(1 + WINDOW_MAX);

                if part_index % HASHMAP_MAX_LEN == 0 {
                    let segment = part_index / HASHMAP_MAX_LEN;
                    let hstart = segment * HASHMAP_MAX_LEN;
                    let hend = ((segment + 1) * HASHMAP_MAX_LEN).min(self.parts.len());
                    let slice = &self.hashmap[hstart * MAPHASH_LEN..hend * MAPHASH_LEN];
                    actions.hmu =
                        Some(pack_resource_hmu(&self.hash, segment as u64, slice));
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
        actions
    }

    /// `validate_proof(proof_data)` (`:782-797`): `len==64` ∧
    /// `proof_data[32:] == expected_proof` → COMPLETE.
    pub fn on_proof(&mut self, proof_data: &[u8]) -> bool {
        if proof_data.len() == 64 && proof_data[32..] == self.expected_proof[..] {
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
        let sdu = crate::consts::SDU; // 431, как Min↔Min Link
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
                let (_h, seg, hm) =
                    min_packet::resource::unpack_resource_hmu(hmu).expect("hmu");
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
}
