// SPDX-License-Identifier: Apache-2.0
//! HDLC framing of a byte stream (TCP and the like): the first thing a node
//! does with bytes off the socket. The only verdict is "no panic".

#![no_main]

use libfuzzer_sys::fuzz_target;
use min_packet::hdlc::{drain_hdlc_frames, hdlc_decode_frame, split_hdlc_frames_consumed};

fuzz_target!(|data: &[u8]| {
    let _ = hdlc_decode_frame(data);
    let mut rx = data.to_vec();
    let _ = drain_hdlc_frames(&mut rx);
    let _ = split_hdlc_frames_consumed(data);
});
