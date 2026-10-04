// SPDX-License-Identifier: Apache-2.0
//! `CRYPTO-PROFILE-WORKLOAD-IS-BLIND`: нагрузка, ДОКАЗАННО крипто-связанная.
//!
//! Прежний прибор (`cargo test -p min-ratchet`, wall всего прогона) дал
//! плоскую линию и на контрольной руке `opt-level = 0` тоже — то есть
//! отвечал не про крипту, а про установку сцены и ввод-вывод. Здесь сцены
//! нет вовсе: три цикла по чистым функциям, ноль файлов, ноль сокетов.
//!
//! **Три цикла, и один из них — отрицательный контроль.** Строфы
//! `[profile.dev.package.*]` в корневом `Cargo.toml` перечисляют пакеты
//! ПОИМЁННО, и список этот неполон по построению (сам он это и признаёт:
//! «Новая крипто-зависимость, забытая здесь, … возвращает тесту часть
//! debug-цены»). Значит цикл по пакету ИЗ списка обязан ускоряться строфой,
//! а цикл, до которого строфа не достаёт, — нет:
//!
//! | цикл | считает | ускоряется строфой |
//! |---|---|---|
//! | `hkdf` | `hkdf` + `sha2` | да |
//! | `asym` | `x25519-dalek` + `curve25519-dalek` | да |
//! | `aead` | `chacha20poly1305` | **нет, и это доказано** |
//!
//! ⚠️ **Основание третьей строки сменилось 2026-09-01, а сама строка — нет.**
//! Прежняя редакция этого докблока говорила «`chacha20poly1305` ВНЕ списка».
//! Он теперь В СПИСКЕ, и цикл всё равно не ускоряется: `Aead::encrypt` и
//! обвязка `cipher` — дженерики, они мономорфизируются в codegen-unit
//! ВЫЗЫВАЮЩЕГО, а вызывающий (`min-crypto`) — member workspace'а на
//! opt-level 0, куда `[profile.dev.package.<зависимость>]` не достаёт по
//! построению (`crates/min-crypto/src/aead.rs:62-87`). Замер отдельным
//! крейтом вне дерева, медианы 6 повторов: без строф 921 мкс · со строфой
//! `chacha20poly1305` **927 мкс, то есть ноль** · `package."*"` 574 мкс
//! (потолок, 1.60×) · потолок + opt-level у вызывающего 11.9 мкс (77×).
//! То есть контроль стал СИЛЬНЕЕ: он держится не на том, что имя забыли в
//! списке, а на свойстве языка, которое списком не чинится.
//!
//! Прибор без такого контроля неотличим от прибора, который просто меряет
//! общую скорость машины.
//!
//! **Как гонять** (`#[ignore]`, потому что это измеритель, а не страж):
//!
//! ```text
//! # рука «строфы работают» — профиль дерева как есть
//! cargo test -p min-crypto --test profile_workload -- --ignored --nocapture
//! # рука «строф нет» — opt-level 0 поверх всего; ОТДЕЛЬНЫЙ target,
//! # иначе перекомпиляция прилетит соседним сессиям
//! CARGO_TARGET_DIR=$HOME/.cache/min-optzero-target RUSTFLAGS='-C opt-level=0' \
//!   cargo test -p min-crypto --test profile_workload -- --ignored --nocapture
//! ```
//!
//! Порог годности прибора назван записью бэклога: нагрузка годится, если
//! руки расходятся **хотя бы вдвое**. Число итераций правится через
//! `MIN_CRYPTO_PROFILE_SCALE` (целое, по умолчанию 1) — на занятой машине
//! удобнее поднять, чем спорить о шуме.

use std::time::{Duration, Instant};

use min_crypto::{aead, hkdf_kdf};
use min_identity::PrivateIdentity;

fn scale() -> u32 {
    std::env::var("MIN_CRYPTO_PROFILE_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
}

#[allow(clippy::print_stdout)]
fn report(name: &str, iters: u32, elapsed: Duration) {
    println!(
        "profile_workload {name}: {iters} итераций за {:.3} с = {:.1} мкс/операция",
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1e6 / f64::from(iters),
    );
}

#[test]
#[ignore = "измеритель: гоняется руками, см. докблок файла"]
fn crypto_bound_workload() {
    let iters_hkdf = 20_000 * scale();
    let iters_asym = 300 * scale();
    let iters_aead = 3_000 * scale();

    // --- hkdf: HKDF-SHA256, пакеты `hkdf` и `sha2` — ОБА в списке строф.
    let mut sink = 0u8;
    let t = Instant::now();
    for i in 0..iters_hkdf {
        let out = hkdf_kdf::derive_array::<32>(&i.to_le_bytes(), Some(b"salt"), b"min/profile");
        sink ^= out[0];
    }
    report("hkdf", iters_hkdf, t.elapsed());

    // --- asym: X25519 в обе стороны, `x25519-dalek`/`curve25519-dalek` — в
    // списке. Конверт под парой тащит ещё и AEAD, но скалярное умножение
    // здесь на порядки дороже, поэтому цикл всё равно про асимметрику.
    let peer = PrivateIdentity::generate();
    let peer_pub = peer.public();
    let seed = [0x5Eu8; min_crypto::pair_envelope::PAIR_SEED_LEN];
    let t = Instant::now();
    for _ in 0..iters_asym {
        let wire = min_crypto::pair_envelope::seal(&peer_pub, &seed, b"payload");
        let open =
            min_crypto::pair_envelope::open(&peer, &wire, |_| Some(zeroize::Zeroizing::new(seed)))
                .unwrap();
        sink ^= open.plaintext[0];
    }
    report("asym", iters_asym, t.elapsed());

    // --- aead: XChaCha20-Poly1305. Отрицательный контроль: пакет В СПИСКЕ,
    // но дженерик мономорфизируется у вызывающего — строфа сюда не достаёт.
    // Отрицательный контроль: эта строка обязана НЕ меняться между руками.
    let key = [7u8; 32];
    let payload = vec![0xABu8; 4096];
    let t = Instant::now();
    for _ in 0..iters_aead {
        let wire = aead::seal(
            min_crypto::suite::CryptoSuite::XChaChaPqHybrid,
            &key,
            b"min/profile",
            &payload,
        );
        let open = aead::open(&key, b"min/profile", &wire).unwrap();
        sink ^= open[0];
    }
    report("aead", iters_aead, t.elapsed());

    // Держим результаты живыми, иначе оптимизатор вправе выкинуть циклы
    // целиком — и рука `opt-level = 2` «ускорится» до нуля ни от чего.
    assert_ne!(
        sink, 1,
        "sink: {sink} (значение не важно, важно потребление)"
    );
}
