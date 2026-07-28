//! ANNOUNCE-A3b: подтяжка PQ-бандла пира по установленному Link'у.
//!
//! A3a дал кодек и самопроверку бандла (`min_ratchet::pq_bundle`), но ни одного
//! байта на провод. Здесь — проводка: **запрос → ответ Resource'ом → привязка
//! проверенного ключа к записи о пире**. Разбор — `plans/announce-redesign.md`
//! §6.2/§6.3.
//!
//! ## Форма обмена
//!
//! ```text
//! Alice                                            Bob
//!   │  LinkRequest ──────────────────────────────────▶   классический Link
//!   │  ◀──────────────────────────────────── LinkProof   (X25519+Ed25519)
//!   │  запрос 26 Б, ctx = CONTEXT_PQ_BUNDLE_REQ ────▶   «дай бандл адреса X»
//!   │  ◀───────────────── бандл 6915 Б Resource'ом      (чанки + ARQ)
//!   │  verify против адреса X (S8c) → persist
//! ```
//!
//! Запрос и ответ едут РАЗНЫМИ путями намеренно: 26 Б влезают в один
//! Link-пакет, 6915 Б — нет (на BLE это 39 фрагментов, и потеря любого убила бы
//! всю передачу; ровно эту болезнь A3 и лечит). `min-resource` (R0..R4d) уже
//! даёт чанки с ретраями поверх Link'а, поэтому новой транспортной подсистемы
//! не заводим.
//!
//! ## Почему это безопасно без дополнительной аутентификации Link'а
//!
//! Бандл самопроверяем: `verify` пересчитывает адрес из присланного ML-DSA-ключа
//! и сверяет с тем, который **назвал проверяющий**. Значит подсунуть чужой
//! ключевой материал нельзя ни с Link'а к другому пиру, ни MITM'ом посередине —
//! отказ наступает по адресной привязке, а не по доверию к каналу. Отсюда и
//! структура состояния: [`BundlePull`] помнит, ЧЕЙ бандл мы ждём на этом
//! link_id, и без этой памяти принять ответ попросту нечем.
//!
//! ## Что здесь НЕ делается
//!
//! Триггера «нет PQ-ключа ⇒ подтяни» нет: он появится в A4 вместе с ленивой
//! подтяжкой в момент отправки. A3b даёт механизм и явную команду
//! (`NodeCommand::RequestPqBundle`), announce пока по-прежнему толстый, поэтому
//! слайс аддитивен — ничего существующего он не ломает.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_packet::CONTEXT_PQ_BUNDLE_REQ;
use min_path::{PathEntry, PathTable};
use min_ratchet::pq_bundle::{
    encode_bundle_request, PqBundle, PqBundleError, FRESHNESS_LEN, PQ_BUNDLE_PREFIX,
    PQ_BUNDLE_WIRE_LEN,
};
use min_ratchet::pqxdh::MLKEM1024_EK_LEN;
use thiserror::Error;

use crate::events::LinkRole;

/// Сколько живёт одна попытка подтяжки — от отправки `LinkRequest` до сборки
/// бандла. Одно окно на обе фазы: снаружи это единая операция «получить ключи
/// пира», и разбивать её на два таймера значило бы врать про два разных отказа
/// там, где исход один — ключей нет.
///
/// 30 с покрывают LP (10 с в [`crate::node`]-таймерах) плюс передачу ~6.9 КБ
/// Resource'ом с ретраями на медленном линке.
pub const PQ_BUNDLE_PULL_TTL: Duration = Duration::from_secs(30);

/// Одна идущая подтяжка бандла, keyed по `link_id` в `node_loop`.
pub struct BundlePull {
    /// Чей бандл ждём. Этот адрес и будет назван в `PqBundle::verify` —
    /// принять «бандл вообще» API не даёт.
    pub peer: [u8; ADDRESS_LEN],
    pub created_at: tokio::time::Instant,
    pub phase: BundlePullPhase,
}

/// Фаза подтяжки. Зеркало `PathPhase` в [`crate::node`]: состояние живёт в
/// варианте, а не в паре взаимно-исключающих полей.
pub enum BundlePullPhase {
    /// LR отправлен, ждём `LinkProof` с нашим `link_id`.
    AwaitingLinkProof(Box<crate::link_initiator::PendingLink>),
    /// Link установлен, запрос отправлен, ждём Resource с бандлом.
    AwaitingBundle,
}

impl BundlePull {
    pub fn expired(&self, now: tokio::time::Instant) -> bool {
        now.saturating_duration_since(self.created_at) >= PQ_BUNDLE_PULL_TTL
    }
}

/// Peek по context-байту входящего `DataPacket-over-Link`. Mirror
/// `is_ratchet_context` / `is_resource_context`.
pub fn is_pq_bundle_request_context(ctx: u8) -> bool {
    ctx == CONTEXT_PQ_BUNDLE_REQ
}

/// Это payload собранного Resource'а с PQ-бандлом?
///
/// Тег формата (`0xC1`) **плюс точная длина**. Одного тега мало: по тому же
/// Link'у ездит подписанный LXMF-wire, который начинается с `destination_hash`,
/// то есть с равномерно случайного байта — каждое 256-е сообщение выглядело бы
/// «бандлом» и было бы проглочено. Тег здесь опознаёт СВОЁ, а не классифицирует
/// чужое; окончательно чужое отсекает вызывающий, проверяя, что бандл на этом
/// Link'е вообще запрашивали.
pub fn is_pq_bundle_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PREFIX)
}

/// Запечатать запрос бандла для отправки `DataPacket::new_for_link(link_id,
/// payload, CONTEXT_PQ_BUNDLE_REQ)`. `role` — НАША роль в Link'е (`tx_dir`
/// анти-отражение, как у ratchet-обёртки).
pub fn seal_request(
    wanted: &[u8; ADDRESS_LEN],
    link_id: &[u8; 16],
    role: LinkRole,
    link_key: &[u8; 64],
) -> Vec<u8> {
    min_crypto::seal_link(
        link_key,
        link_id,
        role.tx_dir(),
        0,
        &encode_bundle_request(wanted),
    )
}

/// Собрать бандл О СЕБЕ для отправки в ответ. `freshness` даёт вызывающий
/// (node_loop: `generate_random_hash()`) — как и у announce, RNG живёт на слое
/// узла, а не в кодеке.
pub fn build_own_bundle(
    me: &PrivateIdentity,
    my_dest: &Destination,
    mlkem_prekey: &[u8; MLKEM1024_EK_LEN],
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    PqBundle::build(me, my_dest, mlkem_prekey, freshness).to_bytes()
}

#[derive(Debug, Error)]
pub enum BundleBindError {
    #[error("бандл не разобран: {0}")]
    Parse(PqBundleError),
    /// Core-ключи пира неизвестны — проверять бандл не против чего. Так быть
    /// не должно: запрос отправляется по адресу, о котором мы уже что-то знаем.
    #[error("core-ключи пира {peer} неизвестны — проверить бандл не против чего")]
    UnknownPeer { peer: String },
    #[error("бандл отвергнут: {0}")]
    Verify(PqBundleError),
    #[error("persist не удался: {0}")]
    Store(String),
}

/// Проверить пришедший бандл против адреса, ради которого он запрашивался, и —
/// только при успехе — привязать PQ-ключи к записи о пире.
///
/// Порядок «сначала verify, потом запись» тут не стилистический: непроверенный
/// бандл нельзя пускать в `known_destinations` даже временно, иначе
/// `is_pq_bound` начнёт врать, а hybrid-upsert (A2) как раз имеет право
/// перезаписать строку целиком.
///
/// Пишем в оба места, где живёт identity пира: строку на диске (переживает
/// рестарт, warm-up поднимет её уже bound) и in-RAM `PathTable` (иначе текущий
/// процесс до перезапуска считал бы пира core-only и дёргал подтяжку снова).
/// Путевые поля (`next_hop`/`hops`) берём из существующей записи — бандл про
/// маршрут ничего не знает и не должен его затирать.
pub fn bind_verified_bundle(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<(), BundleBindError> {
    let bundle = PqBundle::from_bytes(raw).map_err(BundleBindError::Parse)?;

    let row = store
        .known_dest_get(peer)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let path_entry = path_table.get(&peer).cloned();
    let core = path_entry
        .as_ref()
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            row.as_ref()
                .and_then(|r| PublicIdentity::from_stored_bytes(&r.identity_pub).ok())
        })
        .ok_or_else(|| BundleBindError::UnknownPeer {
            peer: hex::encode(peer),
        })?;

    let bound = bundle
        .verify(&peer, &core)
        .map_err(BundleBindError::Verify)?;

    let (next_hop, hops) = match (&row, &path_entry) {
        (Some(r), _) => (r.next_hop, r.hops),
        (None, Some(e)) => (e.transport_id, e.hops),
        (None, None) => (None, 0),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            // Бандл приехал по живому Link'у — пир только что был на связи.
            last_seen_ms: now_ms,
            mlkem_prekey: Some(bundle.mlkem_prekey.to_vec()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;

    if let Some(entry) = path_entry {
        path_table.seed(
            peer,
            PathEntry {
                public_identity: bound,
                ..entry
            },
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
    use min_store::known_dest::KnownDest;

    struct Peer {
        priv_id: PrivateIdentity,
        dest: Destination,
        prekey: [u8; MLKEM1024_EK_LEN],
    }

    fn peer() -> Peer {
        let priv_id = PrivateIdentity::generate();
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let (_dk, prekey) = derive_static_mlkem_from_seed(&priv_id.mlkem_derivation_seed());
        Peer {
            priv_id,
            dest,
            prekey,
        }
    }

    impl Peer {
        fn bundle_wire(&self) -> Vec<u8> {
            build_own_bundle(
                &self.priv_id,
                &self.dest,
                &self.prekey,
                [0x5A; FRESHNESS_LEN],
            )
        }
        fn core(&self) -> PublicIdentity {
            PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
        }
    }

    /// Записать пира так, как его знает получатель слим-announce: адрес, путь,
    /// core-ключи — и никакого PQ-материала.
    fn seed_core_only(store: &min_store::Store, table: &mut PathTable, p: &Peer, hops: u8) {
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: p.dest.hash,
                identity_pub: p.core().stored_bytes(),
                next_hop: Some([0x42; ADDRESS_LEN]),
                hops,
                last_seen_ms: 1_000,
                mlkem_prekey: None,
            })
            .unwrap();
        table.seed(
            p.dest.hash,
            PathEntry {
                public_identity: p.core(),
                hops,
                transport_id: Some([0x42; ADDRESS_LEN]),
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
            },
        );
    }

    #[test]
    fn bound_bundle_lands_in_store_and_path_table() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 3);
        assert!(!table.get(&p.dest.hash).unwrap().is_pq_bound());

        bind_verified_bundle(&p.bundle_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();

        // Диск: строка стала bound, пре-ключ появился, путь НЕ затёрт.
        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.mlkem_prekey.as_deref(), Some(&p.prekey[..]));
        assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
        assert_eq!(row.hops, 3);
        assert_eq!(row.last_seen_ms, 9_000);

        // RAM: тот же процесс больше не считает пира core-only (иначе A4
        // дёргал бы подтяжку по кругу до рестарта).
        let entry = table.get(&p.dest.hash).unwrap();
        assert!(entry.is_pq_bound());
        assert_eq!(entry.identity_hash(), Some(p.dest.identity_hash));
        assert_eq!(entry.hops, 3);
    }

    /// Несущая гарантия A3b на уровне узла: бандл, снятый с чужого обмена,
    /// не привязывается к нашему пиру — и ничего не записывает.
    #[test]
    fn bundle_of_another_peer_is_rejected_and_writes_nothing() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let victim = peer();
        let attacker = peer();
        seed_core_only(&store, &mut table, &victim, 1);

        let err = bind_verified_bundle(
            &attacker.bundle_wire(),
            victim.dest.hash,
            &mut table,
            &store,
            9_000,
        )
        .expect_err("бандл атакующего не должен привязаться к адресу жертвы");
        assert!(
            matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
            "ожидался отказ по адресной привязке, получено: {err}"
        );

        let row = store.known_dest_get(victim.dest.hash).unwrap().unwrap();
        assert!(
            !row.is_pq_bound(),
            "отвергнутый бандл не должен попасть в store"
        );
        assert!(row.mlkem_prekey.is_none());
        assert!(!table.get(&victim.dest.hash).unwrap().is_pq_bound());
    }

    /// Про пира, о котором не известно ничего, проверять бандл не против чего —
    /// это честный отказ, а не молчаливая запись «на веру».
    #[test]
    fn unknown_peer_is_an_honest_failure() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let err = bind_verified_bundle(&p.bundle_wire(), p.dest.hash, &mut table, &store, 9_000)
            .expect_err("без core-ключей проверка невозможна");
        assert!(matches!(err, BundleBindError::UnknownPeer { .. }));
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());
    }

    /// Демукс payload'а Resource'а: тег формата И точная длина.
    ///
    /// Вторая половина — не педантизм. По тому же Link'у едет подписанный
    /// LXMF-wire, начинающийся со случайного байта `destination_hash`: на одном
    /// теге каждое 256-е сообщение уезжало бы в разбор бандла и терялось.
    #[test]
    fn payload_demux_needs_tag_and_exact_length() {
        let p = peer();
        let wire = p.bundle_wire();
        assert!(is_pq_bundle_payload(&wire));

        // Чужой payload, случайно начавшийся с 0xC1, бандлом не считается.
        let mut lxmf_like = vec![0u8; 512];
        lxmf_like[0] = PQ_BUNDLE_PREFIX;
        assert!(!is_pq_bundle_payload(&lxmf_like));
        // …и наоборот: правильная длина с чужим тегом — тоже не бандл.
        let mut wrong_tag = wire.clone();
        wrong_tag[0] = min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX;
        assert!(!is_pq_bundle_payload(&wrong_tag));

        assert!(!is_pq_bundle_payload(&[]));
    }
}
