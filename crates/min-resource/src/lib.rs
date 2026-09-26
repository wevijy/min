// SPDX-License-Identifier: Apache-2.0
//! `min-resource` — передача произвольного объёма данных поверх Link
//! (RNS `Resource`: chunked transfer, hashmap, advertisement, proof,
//! сегментация). Reference: `python-rns/RNS/Resource.py` (1.2.5).
//!
//! **Архитектура — sans-io** (как `min-channel`): ядро НЕ делает I/O и
//! не знает про async/threading; принимает байты/события, отдаёт
//! решения + дедлайны. `threading.Thread`/`Lock` в `Resource.py` —
//! артефакт Python, НЕ копируется.
//!
//! **Слой-разделение** (зеркало `channel`↔`min-channel`): wire-codec
//! (`ResourceAdvertisement`, REQ/HMU/PRF/ICL/RCL framing, context-байты,
//! `MAPHASH_LEN`/`OVERHEAD`/flag-биты) — слоем ниже в
//! [`min_packet::resource`]; здесь — state-machine (sender/receiver,
//! window-adapt, watchdog, segmentation) поверх него.
//!
//! Wire red-line (R1): `ResourceAdvertisement::{pack,unpack}` +
//! 5 малых payload byte-exact golden vs РЕАЛЬНОГО python-rns 1.2.5.
//! Композиция (R2/R3 close): internal round-trip 1 MB (паттерн
//! Buffer 60 KB) — sender-pipeline → receiver-assemble → байт-равенство.
//!
//! Slice R0 (этот коммит): крейт-скелет + запиненные state-machine
//! константы [`consts`] (деривация SDU/window/таймауты записана один
//! раз — анти-дрейф). Кодек/SM — R1/R2/R3 (carry, Tasks #1–#5).

pub mod compress;
pub mod consts;
pub mod hash;
pub mod receiver;
pub mod sender;
