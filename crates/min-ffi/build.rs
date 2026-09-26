// SPDX-License-Identifier: Apache-2.0
//! Хук сборки UniFFI.
//!
//! В proc-macro режиме (без `.udl`) `uniffi_build::generate_scaffolding` НЕ
//! используется — scaffolding генерируется атрибутами `#[uniffi::export]`
//! прямо в crate. Но мы оставляем `build.rs` пустым шаблоном на случай
//! когда понадобится hybrid-mode (часть API в `.udl`, часть в proc-macro).
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
