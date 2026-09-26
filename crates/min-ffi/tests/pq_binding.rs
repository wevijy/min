// SPDX-License-Identifier: Apache-2.0
//! `ONBOARD-PQ-BOUND-NOT-IN-UI`: `is_pq_bound()` жил только внутри Rust —
//! UI не мог показать, подтянут ли PQ-ключ пира.
//!
//! Главное в этих тестах — что состояний ТРИ. Булев ответ схлопнул бы
//! «ключ ещё не подтянут» и «мы про пира ничего не знаем» в одно `false`,
//! а это разные экраны: в первом случае ждать, во втором — знакомиться.
//! Поэтому здесь есть отдельная рука на попарную различимость: три теста по
//! одному состоянию прошли бы и на реализации, всегда отдающей одно и то же.

use min_ffi::{NodeApi, PqBinding};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_store::{known_dest::KnownDest, Store};
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-pqbind-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

const DEK: [u8; 32] = [0x42; 32];

/// Завести пира в `known_destinations` с ЗАДАННЫМ представлением ключа:
/// hybrid (`stored_bytes`) ⇒ Bound, core-only (`to_bytes`) ⇒ CoreOnly.
/// Пишем в тот же файл, который откроет FFI-метод.
fn seed_peer(dir: &Path, identity: &str, hybrid: bool) -> [u8; ADDRESS_LEN] {
    let idir = dir.join(identity);
    std::fs::create_dir_all(&idir).unwrap();
    let path = idir.join("messages.db");
    let store = Store::open(&path, Some(DEK)).unwrap();
    let peer = PrivateIdentity::generate();
    let pubid = peer.public();
    let identity_pub = if hybrid {
        pubid.stored_bytes()
    } else {
        pubid.to_bytes().to_vec()
    };
    let dest_hash = pubid.hash();
    store
        .known_dest_upsert(&KnownDest {
            dest_hash,
            identity_pub,
            next_hop: None,
            hops: 1,
            last_seen_ms: 1_700_000_000_000,
            prekey: None,
        })
        .unwrap();
    dest_hash
}

fn api_with_identity(dir: &Path) -> std::sync::Arc<NodeApi> {
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    api
}

#[test]
fn hybrid_peer_reads_as_bound() {
    let dir = temp_dir("bound");
    let api = api_with_identity(&dir);
    let peer = seed_peer(&dir, "alice", true);
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
        PqBinding::Bound
    );
}

/// Core-only — это НЕ «пир без PQ», а «бандл ещё не подтянут». Отдельное
/// состояние ровно потому, что оно временное и само пройдёт.
#[test]
fn core_only_peer_reads_as_core_only() {
    let dir = temp_dir("core");
    let api = api_with_identity(&dir);
    let peer = seed_peer(&dir, "alice", false);
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
        PqBinding::CoreOnly
    );
}

#[test]
fn absent_peer_reads_as_unknown() {
    let dir = temp_dir("unknown");
    let api = api_with_identity(&dir);
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode([0xAB; ADDRESS_LEN]))
            .unwrap(),
        PqBinding::Unknown
    );
}

/// Собственно контракт: три состояния попарно различимы. Без этой руки
/// реализация «всегда Unknown» прошла бы ровно один тест из трёх выше, а
/// «всегда Bound» — другой, и по отдельности это выглядело бы как частичная
/// поломка, а не как отсутствие различителя.
#[test]
fn the_three_states_are_pairwise_distinct() {
    let dir = temp_dir("triple");
    let api = api_with_identity(&dir);
    let bound = seed_peer(&dir, "alice", true);
    let core = seed_peer(&dir, "alice", false);

    let got = api
        .pq_bindings(
            "alice".into(),
            vec![
                hex::encode(bound),
                hex::encode(core),
                hex::encode([0xCD; ADDRESS_LEN]),
            ],
        )
        .unwrap();

    assert_eq!(
        got,
        vec![PqBinding::Bound, PqBinding::CoreOnly, PqBinding::Unknown]
    );
}

/// Порядок и длина ответа обязаны совпадать со входом, а неизвестный пир —
/// давать `Unknown`, а не выпадать. Пропуск сдвинул бы индексы, и UI молча
/// приписал бы состояние соседней строке списка.
#[test]
fn batch_preserves_order_and_length_with_unknowns_interleaved() {
    let dir = temp_dir("order");
    let api = api_with_identity(&dir);
    let bound = seed_peer(&dir, "alice", true);

    let input = vec![
        hex::encode([0x01; ADDRESS_LEN]),
        hex::encode(bound),
        hex::encode([0x02; ADDRESS_LEN]),
        hex::encode(bound),
    ];
    let got = api.pq_bindings("alice".into(), input.clone()).unwrap();

    assert_eq!(got.len(), input.len(), "длина обязана совпадать со входом");
    assert_eq!(
        got,
        vec![
            PqBinding::Unknown,
            PqBinding::Bound,
            PqBinding::Unknown,
            PqBinding::Bound
        ],
        "позиции обязаны соответствовать входу — иначе UI припишет чужое состояние"
    );
}

#[test]
fn batch_of_nothing_is_empty_not_an_error() {
    let dir = temp_dir("empty");
    let api = api_with_identity(&dir);
    assert!(api.pq_bindings("alice".into(), vec![]).unwrap().is_empty());
}

/// Битый hex — ошибка ВЫЗЫВАЮЩЕГО, а не «неизвестный пир». Подменять его на
/// `Unknown` значило бы спрятать опечатку в коде UI под видом легитимного
/// состояния, поэтому метод отказывает целиком.
#[test]
fn malformed_hex_is_rejected_not_silently_unknown() {
    let dir = temp_dir("badhex");
    let api = api_with_identity(&dir);

    assert!(api.pq_binding("alice".into(), "не-хекс".into()).is_err());
    assert!(api.pq_bindings("alice".into(), vec!["zz".into()]).is_err());

    // И в середине списка — тоже отказ, а не тихий Unknown на этой позиции.
    let peer = seed_peer(&dir, "alice", true);
    assert!(api
        .pq_bindings(
            "alice".into(),
            vec![hex::encode(peer), "оопс".into(), hex::encode(peer)]
        )
        .is_err());
}
