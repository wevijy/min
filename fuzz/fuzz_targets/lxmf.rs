// SPDX-License-Identifier: Apache-2.0
//! LXMF message and group meta parsers of `min-lxmf`. The only verdict is
//! "no panic".

#![no_main]

use libfuzzer_sys::fuzz_target;
use min_lxmf::{GroupCatchup, GroupNack};

fuzz_target!(|data: &[u8]| {
    let _ = min_lxmf::parse(data);
    let _ = min_lxmf::parse_carried(data);
    let _ = GroupCatchup::parse(data);
    let _ = GroupNack::parse(data);
});
