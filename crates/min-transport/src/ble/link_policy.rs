// SPDX-License-Identifier: Apache-2.0
//! Pure decisions of the BLE radio about a link, ported from the Android side
//! (`BleLinkPolicy.kt`, `BleRadioManager.kt` companion) for the desktop radio.
//!
//! Only what a radio needs to decide is here; the Kotlin helpers that exist
//! to clean Android's maps (`serverDisconnectCleanup`, …) have their Rust
//! counterpart in the ownership of [`crate::ble::peripheral::PeripheralCore`].

use crate::ble::fragment::HEADER_SIZE;
use crate::ble::profile::LABEL_LEN;

/// `BLE-UNBOUNDED-CONCURRENT-DIAL`: the cap on simultaneous central links
/// (dialing + established), the same number as `MAX_CENTRAL_LINKS` on Android.
pub const MAX_CENTRAL_LINKS: usize = 4;

/// ATT header in front of a value in a write or a notification:
/// opcode(1) ‖ handle(2).
pub const ATT_VALUE_OVERHEAD: u16 = 3;

/// The longest attribute value (Bluetooth Core, Vol 3 Part F §3.2.9). At the
/// maximum ATT MTU 517 it is less than `ATT_MTU − 3`; Android throws on a
/// longer write (TASK-885).
pub const MAX_ATT_VALUE: u16 = 512;

/// `BLE-GATT-READ-IGNORES-OFFSET`: the tail of a characteristic value for ATT
/// READ_BLOB. `None` means the offset is past the end of the value, so the
/// response is `InvalidOffset`, not the start of the buffer again.
pub fn att_read_slice(value: &[u8], offset: usize) -> Option<&[u8]> {
    value.get(offset..)
}

/// How many value bytes fit into one ATT READ response: `ATT_READ_RSP` =
/// opcode(1) ‖ value.
pub fn max_read_payload(att_mtu: u16) -> usize {
    usize::from(att_mtu).saturating_sub(1)
}

/// `BLE-IDENTITY-CHAR-MTU`: whether the label still fits one READ response at
/// this MTU. `false` = the handshake cannot pass, drop the link at once.
pub fn identity_fits(att_mtu: u16) -> bool {
    max_read_payload(att_mtu) >= LABEL_LEN
}

/// `BLE-UNBOUNDED-CONCURRENT-DIAL` + `BLE-MAC-ARBITRATION-DEAD`: whether to
/// open one more central connection. No MAC input, on purpose.
pub fn should_dial_peer(already_connected: bool, active_links: usize, max_links: usize) -> bool {
    !already_connected && active_links < max_links
}

/// `BLE-PREPARED-WRITE-UNHANDLED`: what to do with a write request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteDisposition {
    /// A plain write: run the protocol.
    Process,
    /// A long or prepared write. The protocol never uses them; executing a
    /// fragment as a plain write ran the protocol twice and out of order.
    RejectUnsupported,
}

/// The disposition of a write with this `offset`. BlueZ assembles a long
/// write itself and hands it over with its offset, so a non-zero offset is
/// the only trace a prepared write leaves on the desktop side.
pub fn write_disposition(offset: u16, prepared: bool) -> WriteDisposition {
    if prepared || offset != 0 {
        WriteDisposition::RejectUnsupported
    } else {
        WriteDisposition::Process
    }
}

/// TASK-459, `plans/cli-ble-peer-linux.md` §1.6 (2): the size of the chunks
/// a radio asks the fragmenter for, the largest value that fits one ATT
/// write or notification at `att_mtu`, further capped by the transport's own
/// limit (`io_limit`, BlueZ's file descriptor) when known.
///
/// **Not ATT_MTU.** The fragmenter cuts chunks of exactly the number it is
/// given, and an ATT value is at most `ATT_MTU − 3` and [`MAX_ATT_VALUE`].
/// The Android radio reports the raw ATT_MTU, so the FFI border passes it
/// through here; until TASK-885 it did not, and every full chunk was refused.
///
/// `None` when not even a fragment header fits — the fragmenter would panic
/// on it, and no link can carry data then.
pub fn chunk_capacity(att_mtu: u16, io_limit: Option<usize>) -> Option<u16> {
    let att = att_mtu
        .saturating_sub(ATT_VALUE_OVERHEAD)
        .min(MAX_ATT_VALUE);
    let cap = match io_limit {
        Some(limit) => att.min(u16::try_from(limit).unwrap_or(u16::MAX)),
        None => att,
    };
    (usize::from(cap) > HEADER_SIZE).then_some(cap)
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE`: a fresh one-off label for one GATT
/// connection, from the OS CSPRNG. The caller mints it once per connection
/// and returns the same bytes for every read at any offset.
pub fn mint_label() -> [u8; LABEL_LEN] {
    rand::random()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_slice_honours_the_offset_and_refuses_past_the_end() {
        let v = [1u8, 2, 3];
        assert_eq!(att_read_slice(&v, 0), Some(&v[..]));
        assert_eq!(att_read_slice(&v, 2), Some(&v[2..]));
        assert_eq!(att_read_slice(&v, 3), Some(&[][..]));
        assert_eq!(att_read_slice(&v, 4), None);
    }

    #[test]
    fn the_label_needs_mtu_25() {
        assert!(!identity_fits(23));
        assert!(!identity_fits(24));
        assert!(identity_fits(25));
    }

    #[test]
    fn dial_cap_and_dedup() {
        assert!(should_dial_peer(false, 0, MAX_CENTRAL_LINKS));
        assert!(!should_dial_peer(true, 0, MAX_CENTRAL_LINKS));
        assert!(!should_dial_peer(
            false,
            MAX_CENTRAL_LINKS,
            MAX_CENTRAL_LINKS
        ));
    }

    #[test]
    fn offsets_and_prepared_writes_are_refused() {
        assert_eq!(write_disposition(0, false), WriteDisposition::Process);
        assert_eq!(
            write_disposition(1, false),
            WriteDisposition::RejectUnsupported
        );
        assert_eq!(
            write_disposition(0, true),
            WriteDisposition::RejectUnsupported
        );
    }

    /// §1.6 (2): a chunk never exceeds what one ATT value carries.
    #[test]
    fn a_chunk_fits_one_att_value() {
        for att in [23u16, 25, 185, 247, 507, 512, 515] {
            let cap = chunk_capacity(att, None).expect("a header fits");
            assert_eq!(cap, att - ATT_VALUE_OVERHEAD, "att {att}");
        }
        // TASK-885: past MTU 515 the longest attribute value is the limit.
        assert_eq!(chunk_capacity(516, None), Some(512));
        assert_eq!(chunk_capacity(517, None), Some(512));
        assert_eq!(chunk_capacity(185, Some(180)), Some(180));
        assert_eq!(chunk_capacity(185, Some(4000)), Some(182));
        assert_eq!(chunk_capacity(8, None), None);
    }

    #[test]
    fn labels_are_fresh() {
        assert_ne!(mint_label(), mint_label());
    }
}
