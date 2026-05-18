//! Resource↔Link coupling (R4a). Per-Link Resource-сессии +
//! context-router. Зеркало sans-io: работает на УЖЕ расшифрованном
//! plaintext (caller сделал `token.decrypt`, как `handlers.rs`),
//! отдаёт пакеты-к-отправке (caller Token-шифрует в DataPacket).
//!
//! **Осознанная девиация vs RNS (faithful-boundary, goal п.5; как
//! S2b-DEV/PROP-WIRE-COMPAT):** RNS Resource сам шифрует поток и НЕ
//! даёт Link дважды шифровать part'ы (MTU-оптимизация). Min Link-
//! data путь ВСЕГДА Token-шифрует тело DataPacket (`handlers.rs`
//! `token.decrypt`→`match context`) — part'ы едут double-Token
//! (Resource-encrypt + Link-encrypt, оба session-key). Min↔Min
//! корректно (симметрично расшифровывается); interop Resource-over-
//! Link с чужим RNS отличался бы на этом слое (НЕ в Resource-codec
//! байтах — R1 golden-locked). Записано как девиация, не баг.
//!
//! Resource sans-io ядро (R0–R3) + Link-initiator (R4a-pre) уже
//! verified; здесь — склейка + демультиплексирование нескольких
//! одновременных Resource по resource-hash (advisor-инвариант).

use min_packet::resource::{
    unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement, RESOURCE_ADV_CONTEXT,
    RESOURCE_CONTEXT, RESOURCE_HASH_LEN, RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT,
    RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
};
use min_resource::consts::SDU;
use min_resource::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver};
use min_resource::sender::{ResourceSender, SenderError};
use std::collections::HashMap;

/// Пакет к отправке: `(context_byte, plaintext_payload)`. Caller
/// Token-шифрует payload и шлёт `DataPacket::new_for_link`.
pub type OutPacket = (u8, Vec<u8>);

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
}

/// Per-Link Resource-состояние. `outgoing`/`incoming` keyed by
/// resource-hash (32B) — демультиплексор нескольких одновременных
/// Resource поверх одного Link (advisor-инвариант).
pub struct ResourceLinkState {
    derived_key: [u8; 64],
    outgoing: HashMap<Vec<u8>, ResourceSender>,
    incoming: HashMap<Vec<u8>, ResourceReceiver>,
}

impl ResourceLinkState {
    /// Новое состояние поверх установленного Link session key.
    pub fn new(derived_key: [u8; 64]) -> Self {
        Self {
            derived_key,
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
        }
    }

    fn token(&self) -> Result<min_crypto::Token, String> {
        min_crypto::Token::from_derived_key(&self.derived_key[..]).map_err(|e| e.to_string())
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
        let token = self.token()?;
        let (sender, adv) = ResourceSender::new(
            data,
            data, // payload_stream = raw (НЕ double-compress: Resource auto-... — R3 без compress-флага; bz2 = R4-carry)
            false,
            prefix_random,
            resource_random,
            SDU,
            None,
            |p| token.encrypt(p),
        )
        .map_err(|e: SenderError| e.to_string())?;
        let rhash = adv.h.clone();
        let adv_payload = adv.pack(0);
        self.outgoing.insert(rhash.clone(), sender);
        Ok((rhash, (RESOURCE_ADV_CONTEXT, adv_payload)))
    }

    /// Маршрутизация входящего RESOURCE-пакета (plaintext уже
    /// расшифрован Link-Token caller'ом, как `handlers.rs`).
    pub fn route(&mut self, context: u8, plain: &[u8]) -> RouterOut {
        let mut out = RouterOut::default();
        match context {
            RESOURCE_ADV_CONTEXT => self.on_advertisement(plain, &mut out),
            RESOURCE_REQ_CONTEXT => self.on_request(plain, &mut out),
            RESOURCE_CONTEXT => self.on_part(plain, &mut out),
            RESOURCE_HMU_CONTEXT => self.on_hmu(plain, &mut out),
            RESOURCE_PRF_CONTEXT => self.on_proof(plain, &mut out),
            RESOURCE_ICL_CONTEXT | RESOURCE_RCL_CONTEXT => self.on_cancel(plain),
            _ => {}
        }
        out
    }

    fn on_advertisement(&mut self, plain: &[u8], out: &mut RouterOut) {
        let Ok(adv) = ResourceAdvertisement::unpack(plain) else {
            return;
        };
        let rhash = adv.h.clone();
        if self.incoming.contains_key(&rhash) {
            return; // уже принимаем (RNS: ignore dup adv)
        }
        let Ok(rx) = ResourceReceiver::accept(&adv, SDU) else {
            return;
        };
        self.incoming.insert(rhash.clone(), rx);
        // первый REQ
        if let Some(req) = self.incoming.get_mut(&rhash).unwrap().take_request() {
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
    }

    fn on_part(&mut self, part: &[u8], out: &mut RouterOut) {
        // Демультиплексор: part не несёт resource-hash. Скармливаем
        // приёмникам; владелец = тот, чей `progress` вырос (map_hash
        // с ЕГО random_hash совпал). Чужим = no-op (нет совпадения).
        // Реакция — ПО `outcome` (как R3-драйвер), НЕ на каждый part:
        //   ReadyToAssemble → assemble+proof; NeedRequest (окно
        //   выбрано, outstanding==0) → следующий REQ; InFlight → ждём
        //   остаток окна (иначе REQ-флуд + повторные параллельные
        //   запросы тех же part'ов).
        let mut owner: Option<(Vec<u8>, PartOutcome)> = None;
        for (rh, rx) in self.incoming.iter_mut() {
            let before = rx.progress();
            let outcome = rx.on_part(part);
            if rx.progress() > before {
                owner = Some((rh.clone(), outcome));
                break;
            }
        }
        let Some((rh, outcome)) = owner else { return };
        match outcome {
            PartOutcome::ReadyToAssemble => {
                let dk = self.derived_key;
                let rx = self.incoming.get_mut(&rh).unwrap();
                let res = rx.assemble(|s| {
                    min_crypto::Token::from_derived_key(&dk[..])
                        .ok()
                        .and_then(|t| t.decrypt(s).ok())
                });
                match res {
                    Ok(AssembleOutcome::Complete(a)) => {
                        out.sends.push((RESOURCE_PRF_CONTEXT, a.proof_payload));
                        out.completed = Some((rh.clone(), a.data));
                        self.incoming.remove(&rh);
                    }
                    Ok(AssembleOutcome::Corrupt) | Err(_) => {
                        self.incoming.remove(&rh);
                    }
                }
            }
            PartOutcome::NeedRequest => {
                if let Some(req) = self.incoming.get_mut(&rh).unwrap().take_request() {
                    out.sends.push((RESOURCE_REQ_CONTEXT, req));
                }
            }
            PartOutcome::InFlight => {}
        }
    }

    fn on_hmu(&mut self, plain: &[u8], out: &mut RouterOut) {
        let Ok((hash, seg, hm)) = unpack_resource_hmu(plain) else {
            return;
        };
        let Some(rx) = self.incoming.get_mut(&hash) else {
            return;
        };
        rx.on_hashmap_update(seg, &hm);
        if let Some(req) = rx.take_request() {
            out.sends.push((RESOURCE_REQ_CONTEXT, req));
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

    fn on_cancel(&mut self, plain: &[u8]) {
        if plain.len() >= RESOURCE_HASH_LEN {
            let h = plain[..RESOURCE_HASH_LEN].to_vec();
            self.incoming.remove(&h);
            self.outgoing.remove(&h);
        }
    }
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
                let r = b.route(ctx, &p);
                if let Some((_h, data)) = r.completed {
                    return data;
                }
                to_a.extend(r.sends);
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.route(ctx, &p);
                to_b.extend(r.sends);
            } else {
                panic!("обе очереди пусты — transfer не сошёлся");
            }
        }
        panic!("петля исчерпана");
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
                let r = b.route(ctx, &p);
                if let Some((h, data)) = r.completed {
                    if h == _h1 {
                        got1 = Some(data);
                    } else if h == _h2 {
                        got2 = Some(data);
                    }
                }
                q_a.extend(r.sends);
            } else if let Some((ctx, p)) = q_a.pop_front() {
                let r = a.route(ctx, &p);
                q_b.extend(r.sends);
            } else {
                break;
            }
        }
        assert_eq!(got1.as_deref(), Some(p1.as_slice()), "resource1 demux");
        assert_eq!(got2.as_deref(), Some(p2.as_slice()), "resource2 demux");
    }
}
