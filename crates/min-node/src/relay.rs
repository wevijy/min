//! Pure-logic helpers для `transport-mode = on` relay-логики.
//!
//! Reference: `RNS/Transport.py::transport_outgoing` (~строки 1100-1200).
//!
//! При relay:
//! 1. `hops++`. Если `hops > MAX_HOPS` → drop (loop guard).
//! 2. HEADER_1 → HEADER_2: впихиваем `transport_id` = hash промежуточного узла
//!    (наш long-term identity hash).
//! 3. Анти-цикл tag-cache для path-request: одну `(target_hash, tag)` пару
//!    форвардим только раз в окне.
//!
//! Pure logic — без сокетов, без I/O, без tokio. Caller вызывает helpers,
//! применяет (или нет) выводы, шлёт через `ServerSender::broadcast_except`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_packet::{AnnouncePacket, DataPacket, LinkProof, LinkRequest, PathRequest, ProofPacket};

/// Reference RNS `Transport.PATHFINDER_E = 1`-ish — мы используем 128 как safety.
/// На практике mesh из 5-10 hop'ов — это уже много; 128 — overkill.
pub const MAX_HOPS: u8 = 128;

/// Time-to-live для записей tag-cache. Reference RNS `PR_TAG_WINDOW = 30s`.
pub const TAG_CACHE_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-4: окно dedup relay'а LinkRequest. Flood-дубли в петлевой
/// топологии прилетают в пределах десятков ms — 500ms их давит. ИНВАРИАНТ:
/// должен оставаться МЕНЬШЕ базы retransmit-backoff инициатора (1s+,
/// SIM-FIND-6/9), иначе relay съест намеренный ретрансмит LR.
pub const LR_RELAY_DEDUP_TTL: Duration = Duration::from_millis(500);

/// Кеш `(target_hash, tag) → first_seen` для anti-loop path-request.
pub struct TagCache {
    seen: HashMap<([u8; 16], [u8; 16]), Instant>,
    ttl: Duration,
}

impl Default for TagCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TagCache {
    pub fn new() -> Self {
        Self::with_ttl(TAG_CACHE_TTL)
    }

    /// Кеш с нестандартным окном (SIM-FIND-4: короткое окно LR-relay-dedup).
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
        }
    }

    /// Записать `(target, tag)` как seen. Возвращает `true` если это новая запись
    /// (caller должен форвардить), `false` если дубликат в окне.
    pub fn try_record(&mut self, target: [u8; 16], tag: [u8; 16], now: Instant) -> bool {
        self.gc(now);
        let key = (target, tag);
        if self.seen.contains_key(&key) {
            return false;
        }
        self.seen.insert(key, now);
        true
    }

    /// Удалить записи старше TTL кеша.
    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.seen
            .retain(|_, t| now.saturating_duration_since(*t) <= ttl);
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Подготовить relayed-копию announce-пакета. Возвращает `None` если hops уже
/// превышен (нужно drop).
///
/// `our_transport_id` — наш long-term identity hash (16 байт), которым мы
/// помечаем себя как промежуточный узел в HEADER_2.
pub fn prepare_relayed_announce(
    src: &AnnouncePacket,
    our_transport_id: [u8; 16],
) -> Option<AnnouncePacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    // Если уже был HEADER_2 (transport_id заполнен прошлым relay'ом), переписываем
    // только если sender = мы сами — иначе сохраняем исходный (loop detection
    // делается через hops). На практике для MVP пишем наш id всегда — это даёт
    // ясный "last hop" semantics, который RNS использует.
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// Подготовить relayed-копию data-пакета. Возвращает `None` если hops превышен.
pub fn prepare_relayed_data(src: &DataPacket, our_transport_id: [u8; 16]) -> Option<DataPacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// Подготовить relayed-копию path-request. Возвращает `None` если hops превышен.
pub fn prepare_relayed_path_request(
    src: &PathRequest,
    our_transport_id: [u8; 16],
) -> Option<PathRequest> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// SIM-FIND-1: подготовить relayed-копию `LinkRequest`. Возвращает `None` если
/// hops превышен.
///
/// LR — HEADER_1-пакет (без `transport_id`-слота), поэтому relay только
/// инкрементит `hops` (loop-guard). `link_id` считается по masked-flags +
/// destination + ключам инициатора (`compute_link_id`), НЕ по `hops` — обе
/// стороны получают идентичный id независимо от числа хопов. Не-целевой узел
/// молча дропает LR (`handle_incoming_link_request` → `None`), поэтому флуд
/// безопасен (симметрично relay Data).
pub fn prepare_relayed_link_request(src: &LinkRequest) -> Option<LinkRequest> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// SIM-FIND-1: подготовить relayed-копию `LinkProof`. Возвращает `None` если
/// hops превышен. HEADER_1 — relay только инкрементит `hops`. LP адресован
/// `link_id`'ом; только инициатор с pending-link'ом его consume'ит, прочие
/// молча игнорят.
pub fn prepare_relayed_link_proof(src: &LinkProof) -> Option<LinkProof> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// SIM-FIND-1: подготовить relayed-копию `ProofPacket`. Возвращает `None` если
/// hops превышен. HEADER_1 — relay только инкрементит `hops`. Proof адресован
/// `packet_hash`'ом; узел без соответствующего pending-receipt игнорит.
pub fn prepare_relayed_proof(src: &ProofPacket) -> Option<ProofPacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    fn fake_announce(hops: u8) -> AnnouncePacket {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut p = AnnouncePacket::build(&id, &dest, [0u8; 10], b"x");
        p.hops = hops;
        p
    }

    #[test]
    fn tag_cache_first_record_succeeds() {
        let mut c = TagCache::new();
        let now = Instant::now();
        assert!(c.try_record([1; 16], [2; 16], now));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn tag_cache_duplicate_within_ttl_rejected() {
        let mut c = TagCache::new();
        let t0 = Instant::now();
        c.try_record([1; 16], [2; 16], t0);
        let same = c.try_record([1; 16], [2; 16], t0 + Duration::from_secs(10));
        assert!(!same);
    }

    #[test]
    fn tag_cache_duplicate_after_ttl_accepted() {
        let mut c = TagCache::new();
        let t0 = Instant::now();
        c.try_record([1; 16], [2; 16], t0);
        let later = c.try_record(
            [1; 16],
            [2; 16],
            t0 + TAG_CACHE_TTL + Duration::from_secs(1),
        );
        assert!(later);
    }

    #[test]
    fn tag_cache_with_ttl_short_window_reallows_after_expiry() {
        let mut c = TagCache::with_ttl(LR_RELAY_DEDUP_TTL);
        let t0 = Instant::now();
        assert!(c.try_record([1; 16], [2; 16], t0));
        // Внутри короткого окна — дубль.
        assert!(!c.try_record([1; 16], [2; 16], t0 + Duration::from_millis(100)));
        // После истечения — снова разрешён (ретрансмит инициатора проходит).
        assert!(c.try_record(
            [1; 16],
            [2; 16],
            t0 + LR_RELAY_DEDUP_TTL + Duration::from_millis(1)
        ));
    }

    #[test]
    fn prepare_relayed_announce_increments_hops_and_sets_transport_id() {
        let a = fake_announce(3);
        let our_id = [0xAA; 16];
        let relayed = prepare_relayed_announce(&a, our_id).expect("under MAX_HOPS");
        assert_eq!(relayed.hops, 4);
        assert_eq!(relayed.transport_id, Some(our_id));
    }

    #[test]
    fn prepare_relayed_announce_drops_at_max_hops() {
        let a = fake_announce(MAX_HOPS);
        assert!(prepare_relayed_announce(&a, [0; 16]).is_none());
    }

    #[test]
    fn relayed_announce_wire_format_is_header2_roundtrip() {
        let a = fake_announce(0);
        let our_id = [0x77; 16];
        let relayed = prepare_relayed_announce(&a, our_id).unwrap();
        let bytes = relayed.to_bytes();
        let parsed = AnnouncePacket::from_bytes(&bytes).expect("HEADER_2 parses");
        assert_eq!(parsed.transport_id, Some(our_id));
        assert_eq!(parsed.hops, 1);
        // Подпись осталась валидной — wire-байты роутера не трогает signed fields.
        let _ = parsed.verify().expect("verify after relay");
    }

    #[test]
    fn relayed_data_wire_format_is_header2_roundtrip() {
        // Сборка минимально-валидного DataPacket-стуба.
        let token: Vec<u8> = vec![0xABu8; 96];
        let mut p = DataPacket::new([0x11; 16], token, 0x00);
        p.hops = 5;
        let our_id = [0x99; 16];
        let relayed = prepare_relayed_data(&p, our_id).unwrap();
        let bytes = relayed.to_bytes();
        let parsed = DataPacket::from_bytes(&bytes).expect("HEADER_2 parses");
        assert_eq!(parsed.transport_id, Some(our_id));
        assert_eq!(parsed.hops, 6);
    }

    fn fake_link_request(hops: u8) -> LinkRequest {
        LinkRequest {
            destination_hash: [0x11; 16],
            hops,
            initiator_x25519_pub: [0x22; 32],
            initiator_ed25519_pub: [0x33; 32],
            signalling: None,
            restore_marker: None,
            initiator_mlkem_ek: None,
        }
    }

    fn fake_link_proof(hops: u8) -> LinkProof {
        LinkProof {
            link_id: [0x44; 16],
            hops,
            signature: [0x55; 64],
            responder_x25519_pub: [0x66; 32],
            signalling: None,
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        }
    }

    #[test]
    fn prepare_relayed_link_request_increments_hops_only() {
        let lr = fake_link_request(2);
        let r = prepare_relayed_link_request(&lr).expect("under MAX_HOPS");
        assert_eq!(r.hops, 3);
        // Всё остальное неизменно — compute_link_id стабилен для обеих сторон.
        assert_eq!(r.destination_hash, lr.destination_hash);
        assert_eq!(r.initiator_x25519_pub, lr.initiator_x25519_pub);
        assert_eq!(
            min_packet::compute_link_id(&r),
            min_packet::compute_link_id(&lr),
            "link_id не должен зависеть от hops"
        );
    }

    #[test]
    fn prepare_relayed_link_request_drops_at_max_hops() {
        assert!(prepare_relayed_link_request(&fake_link_request(MAX_HOPS)).is_none());
    }

    #[test]
    fn relayed_link_request_wire_roundtrip() {
        let r = prepare_relayed_link_request(&fake_link_request(0)).unwrap();
        let parsed = LinkRequest::from_bytes(&r.to_bytes()).expect("LR parses");
        assert_eq!(parsed.hops, 1);
        assert_eq!(parsed.destination_hash, r.destination_hash);
    }

    #[test]
    fn prepare_relayed_link_proof_increments_hops_only() {
        let lp = fake_link_proof(4);
        let r = prepare_relayed_link_proof(&lp).expect("under MAX_HOPS");
        assert_eq!(r.hops, 5);
        assert_eq!(r.link_id, lp.link_id);
        assert_eq!(r.signature, lp.signature);
    }

    #[test]
    fn prepare_relayed_link_proof_drops_at_max_hops() {
        assert!(prepare_relayed_link_proof(&fake_link_proof(MAX_HOPS)).is_none());
    }

    #[test]
    fn prepare_relayed_proof_increments_hops_only() {
        let id = PrivateIdentity::generate();
        let mut p = min_packet::ProofPacket::build([0xAB; 16], min_packet::ProofKind::Packet, &id);
        p.hops = 7;
        let r = prepare_relayed_proof(&p).expect("under MAX_HOPS");
        assert_eq!(r.hops, 8);
        assert_eq!(r.packet_hash, p.packet_hash);
        assert_eq!(r.signature, p.signature);
    }

    #[test]
    fn prepare_relayed_proof_drops_at_max_hops() {
        let id = PrivateIdentity::generate();
        let mut p = min_packet::ProofPacket::build([0xAB; 16], min_packet::ProofKind::Packet, &id);
        p.hops = MAX_HOPS;
        assert!(prepare_relayed_proof(&p).is_none());
    }
}
