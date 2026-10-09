// SPDX-License-Identifier: Apache-2.0
//! CLI wrapper over `uniffi_bindgen` for proc-macro mode.
//! Run: `cargo run --bin uniffi-bindgen -- generate --library <path-to-libmin_ffi.so> --language kotlin --out-dir <dir>`.
fn main() {
    uniffi::uniffi_bindgen_main()
}
