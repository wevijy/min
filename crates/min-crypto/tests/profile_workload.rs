// SPDX-License-Identifier: Apache-2.0
//! `CRYPTO-PROFILE-WORKLOAD-IS-BLIND`: a workload that is PROVABLY crypto-bound.
//!
//! The former instrument (`cargo test -p min-ratchet`, wall time of the whole run) gave
//! a flat line, and on the control arm `opt-level = 0` too — that is,
//! it answered not about crypto but about scene setup and I/O. Here there is no scene
//! at all: three loops over pure functions, zero files, zero sockets.
//!
//! **Three loops, one of them a negative control.** The stanzas
//! `[profile.dev.package.*]` in the root `Cargo.toml` list the packages
//! BY NAME, and that list is incomplete by construction (it admits this itself:
//! "A new crypto dependency forgotten here, … returns part of the test's
//! debug cost"). So a loop over a package FROM the list must speed up under the stanza,
//! and a loop that the stanza does not reach must not:
//!
//! | loop | computes | sped up by the stanza |
//! |---|---|---|
//! | `hkdf` | `hkdf` + `sha2` | yes |
//! | `asym` | `x25519-dalek` + `curve25519-dalek` | yes |
//! | `aead` | `chacha20poly1305` | **no, and this is proven** |
//!
//! ⚠️ **The basis for the third row changed on 2026-09-01; the row itself did not.**
//! The former revision of this doc block said "`chacha20poly1305` is OUTSIDE the list".
//! It is now IN the list, and the loop still does not speed up: `Aead::encrypt` and
//! the `cipher` glue are generics; they are monomorphized in the codegen unit of the
//! CALLER, and the caller (`min-crypto`) is a workspace member at opt-level 0, which
//! `[profile.dev.package.<dependency>]` does not reach by construction.
//! `crates/min-crypto/src/aead.rs:62-87`. Measured in a separate
//! crate outside the tree, medians of 6 repeats: without stanzas 921 µs · with stanza
//! `chacha20poly1305` **927 µs, that is, zero** · `package."*"` 574 µs
//! (ceiling, 1.60×) · ceiling + opt-level on the caller 11.9 µs (77×).
//! So the control became STRONGER: it holds not because the name was forgotten in
//! the list, but because of a language property that the list does not fix.
//!
//! An instrument without such a control is indistinguishable from one that merely
//! measures overall machine speed.
//!
//! **How to run** (`#[ignore]`, because this is an instrument, not a guard):
//!
//! ```text
//! # arm "stanzas work" — the tree's profile as is
//! cargo test -p min-crypto --test profile_workload -- --ignored --nocapture
//! # arm "no stanzas" — opt-level 0 over everything; a SEPARATE target,
//! # otherwise the recompilation hits neighbouring sessions
//! CARGO_TARGET_DIR=$HOME/.cache/min-optzero-target RUSTFLAGS='-C opt-level=0' \
//!   cargo test -p min-crypto --test profile_workload -- --ignored --nocapture
//! ```
//!
//! The instrument's fitness threshold is named by a backlog entry: the workload is fit if
//! the arms differ **by at least a factor of two**. The iteration count is set via
//! `MIN_CRYPTO_PROFILE_SCALE` (an integer, default 1) — on a busy machine it is easier
//! to raise it than to argue about noise.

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
        "profile_workload {name}: {iters} iterations in {:.3} s = {:.1} µs/operation",
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1e6 / f64::from(iters),
    );
}

#[test]
#[ignore = "measurer: run by hand, see the file's doc block"]
fn crypto_bound_workload() {
    let iters_hkdf = 20_000 * scale();
    let iters_asym = 300 * scale();
    let iters_aead = 3_000 * scale();

    // --- hkdf: HKDF-SHA256, packages `hkdf` and `sha2` — BOTH are in the stanza list.
    let mut sink = 0u8;
    let t = Instant::now();
    for i in 0..iters_hkdf {
        let out = hkdf_kdf::derive_array::<32>(&i.to_le_bytes(), Some(b"salt"), b"min/profile");
        sink ^= out[0];
    }
    report("hkdf", iters_hkdf, t.elapsed());

    // --- asym: X25519 both ways, `x25519-dalek`/`curve25519-dalek` — in the
    // list. The envelope under the pair also carries AEAD, but the scalar multiplication
    // here is orders of magnitude costlier, so the loop is still about asymmetry.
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

    // --- aead: XChaCha20-Poly1305. Negative control: the package IS in the list,
    // but the generic is monomorphized at the caller — the stanza does not reach here.
    // Negative control: this line must NOT change between arms.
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

    // Keep the results alive, otherwise the optimizer may drop the loops
    // entirely — and the `opt-level = 2` arm would "speed up" to zero for no reason.
    assert_ne!(
        sink, 1,
        "sink: {sink} (value does not matter, consumption does)"
    );
}
