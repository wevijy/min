// SPDX-License-Identifier: Apache-2.0
//! Batch of the propagation queue.

#[cfg(test)]
use std::io::Cursor;

#[allow(unused_imports)]
use crate::*;

/// Container of a propagation batch: `msgpack([timebase_f64, [lxmf_bytes,…]])`
/// (reference LXMF `LXMRouter.propagation_packet` / peering payload).
/// Used by client→node ingestion (Step 4.5 Phase 2/3).
pub fn encode_propagation_batch(timebase: f64, messages: &[Vec<u8>]) -> Result<Vec<u8>, LxmfError> {
    let count =
        u32::try_from(messages.len()).map_err(|_| LxmfError::BatchTooLarge(messages.len()))?;
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 2).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timebase).expect("write_f64 timebase");
    rmp::encode::write_array_len(&mut buf, count).expect("write_array_len msgs");
    for m in messages {
        rmp::encode::write_bin(&mut buf, m).expect("write_bin lxmf");
    }
    Ok(buf)
}

/// Parse a propagation batch. Returns `(timebase, lxmf_msgs)`.
/// Each element is raw LXMF wire bytes (NOT verified here).
///
/// `PUB-SURFACE-IS-MOSTLY-INTERNAL`: `#[cfg(test)] pub(crate)`, not `pub`:
/// the only callers live in `#[cfg(test)] mod tests;` of the same crate
/// (`command grep` over the workspace: 0 external hits, 0 hits outside
/// `tests.rs` inside the crate itself). `cfg(test)` here is not a new decision about
/// the fate of the dead API, but an honest record of an already known fact: the comment
/// below, dated 2026-07-30, said the same thing in words. The capacity guard remains:
/// protection from foreign msgpack does not depend on the visibility of the function.
#[cfg(test)]
pub(crate) fn parse_propagation_batch(buf: &[u8]) -> Result<(f64, Vec<Vec<u8>>), LxmfError> {
    let mut cursor = Cursor::new(buf);
    let outer = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if outer != 2 {
        return Err(LxmfError::BadPayloadShape);
    }
    let timebase = read_f64_flexible(&mut cursor)?;
    let n = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    // `WITH-CAPACITY-UNTRUSTED-N`: `n` is the declared array length from a foreign
    // msgpack, not confirmed by anything before the loop. Each element takes at least
    // a header byte on the wire, so more than `buf.len()` elements cannot physically
    // fit into the buffer, and this is an honest upper estimate.
    // Without it `n = u32::MAX` reserves ~103 GB for `Vec<Vec<u8>>` and brings the
    // process down before `read_bin_or_str` returns `Err` on truncation.
    //
    // A `cfg(test)` function (see the doc above), but the guard remains: even a test
    // caller may receive a hostile fixture byte, and the code here is the
    // same as it would be in the production version.
    let mut messages = Vec::with_capacity((n as usize).min(buf.len()));
    for _ in 0..n {
        messages.push(read_bin_or_str(&mut cursor, MAX_BIN_OR_STR_BYTES)?);
    }
    // PROD-WIRE-TS-GUARD: timebase — untrusted wire-f64 (propagation pickup).
    Ok((finite_or_zero(timebase), messages))
}
