// SPDX-License-Identifier: Apache-2.0
//! `RNS-C2-S4a` hardening: bz2 red-line на ГРАНИЦАХ и на плохо-сжимаемых
//! телах.
//!
//! Соседний `buffer_compat.rs` гоняет committed-корпус из шести векторов,
//! которые все строго меньше `MAX_CHUNK_LEN` и, кроме вырожденных, хорошо
//! сжимаемы. Ровно там, где ломаются порты libbz2 и bomb-guard'ы — на
//! границе чанка и на данных, которые bz2 РАСШИРЯЕТ, — покрытия не было.
//!
//! Корпус сгенерирован ЭТАЛОНОМ (`gen_buffer_edge_vectors.py` поверх
//! реального python-rns 1.2.5), а не нашим кодом: иначе проверка
//! циркулярна и не доказывает ничего.

use min_channel::buffer::{
    compress_chunk, decompress_chunk, BufferError, MAX_CHUNK_LEN, MAX_DATA_LEN,
};
use serde_json::Value;

const V: &str = include_str!("interop/buffer_edge_vectors.json");

fn corpus() -> Value {
    serde_json::from_str(V).expect("buffer_edge_vectors.json parse")
}

/// Границы, по которым нарезан корпус, обязаны совпадать с нашими
/// константами. Иначе «граничные» векторы окажутся про чужую границу и
/// тест будет зелёным ни о чём.
#[test]
fn corpus_boundaries_match_our_constants() {
    let root = corpus();
    assert_eq!(
        root["max_chunk_len"].as_u64().expect("max_chunk_len"),
        MAX_CHUNK_LEN as u64,
        "корпус нарезан по чужому MAX_CHUNK_LEN"
    );
    assert_eq!(
        root["max_data_len"].as_u64().expect("max_data_len"),
        MAX_DATA_LEN as u64,
        "корпус нарезан по чужому MAX_DATA_LEN"
    );
}

/// Красная линия: `compress_chunk` байт-в-байт равен `bz2.compress`
/// РЕАЛЬНОГО python-rns — теперь и на границе, и на несжимаемом входе.
#[test]
fn edge_vectors_compress_byte_exact() {
    let root = corpus();
    let vectors = root["vectors"].as_array().expect("vectors array");
    assert!(
        !vectors.is_empty(),
        "пустой golden — генератор не отработал"
    );

    for v in vectors {
        let desc = v["desc"].as_str().unwrap_or("<no desc>");
        let plain = hex::decode(v["plain_hex"].as_str().unwrap()).unwrap();
        let golden = hex::decode(v["bz2_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            plain.len() as u64,
            v["plain_len"].as_u64().unwrap(),
            "vector «{desc}»: длина plaintext'а разъехалась с заявленной"
        );

        let got = compress_chunk(&plain).expect("compress_chunk");
        assert_eq!(
            got,
            golden,
            "vector «{desc}» (plain_len={}): compress НЕ byte-exact vs python-rns bz2",
            plain.len()
        );
    }
}

/// Bomb-guard на самой границе: ровно [`MAX_CHUNK_LEN`] — легитимный чанк,
/// [`MAX_CHUNK_LEN`]`+1` — отказ. Оба тела при этом настоящие bz2-потоки от
/// эталона, а не мусор, поэтому тест различает ИМЕННО лимит, а не «битый
/// вход».
#[test]
fn edge_vectors_decompress_respects_the_chunk_limit() {
    let root = corpus();
    let vectors = root["vectors"].as_array().expect("vectors array");
    let (mut within, mut past) = (0usize, 0usize);

    for v in vectors {
        let desc = v["desc"].as_str().unwrap_or("<no desc>");
        let plain = hex::decode(v["plain_hex"].as_str().unwrap()).unwrap();
        let golden = hex::decode(v["bz2_hex"].as_str().unwrap()).unwrap();
        let legit = v["decompresses_within_chunk_limit"].as_bool().unwrap();

        if legit {
            within += 1;
            let back = decompress_chunk(&golden)
                .unwrap_or_else(|e| panic!("vector «{desc}»: легитимный чанк отвергнут: {e}"));
            assert_eq!(
                back, plain,
                "vector «{desc}»: decompress roundtrip mismatch"
            );
        } else {
            past += 1;
            assert_eq!(
                decompress_chunk(&golden),
                Err(BufferError::ChunkTooLarge),
                "vector «{desc}»: чанк за лимитом обязан быть отвергнут bomb-guard'ом"
            );
        }
    }

    // Корпус обязан содержать обе стороны границы — иначе одна из веток
    // guard'а просто не исполнялась бы, а тест всё равно был бы зелёным.
    assert!(
        within > 0 && past > 0,
        "корпус не покрывает обе стороны границы"
    );
}

/// Плохо-сжимаемое тело bz2 РАСШИРЯЕТ. Свойство важно не как курьёз:
/// на нём стоит ветка `write_chunk`, которая отказывается от сжатия
/// (`len(compressed) < segment_len`), и корпус обязан её кормить.
#[test]
fn the_corpus_actually_contains_expanding_bodies() {
    let root = corpus();
    let expanding = root["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["bz2_len"].as_u64().unwrap() > v["plain_len"].as_u64().unwrap())
        .count();
    assert!(
        expanding >= 3,
        "корпус снова стал «удобным»: тел, которые bz2 расширяет, всего {expanding}"
    );
}
