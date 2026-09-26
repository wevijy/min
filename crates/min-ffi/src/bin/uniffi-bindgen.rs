// SPDX-License-Identifier: Apache-2.0
//! CLI-обёртка над `uniffi_bindgen` для proc-macro mode.
//! Запуск: `cargo run --bin uniffi-bindgen -- generate --library <path-to-libmin_ffi.so> --language kotlin --out-dir <dir>`.
fn main() {
    uniffi::uniffi_bindgen_main()
}
