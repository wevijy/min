// SPDX-License-Identifier: Apache-2.0
//! The GATT profile of the Min BLE radio: one service, six characteristics.
//!
//! TASK-459: the Android radio (`BleRadioManager.kt`, companion object) is
//! the other owner of these numbers; `ble/handshake_vectors.txt` holds both to
//! one copy, and the Kotlin test `BleHandshakeVectorsTest` reads it.

use min_identity::ADDRESS_LEN;

/// The primary service; the only UUID in the advertisement.
pub const SERVICE_UUID: u128 = 0x37145b00_442d_4a94_917f_8f42c5da28e3;
/// TX: data peripheral → central, NOTIFY.
pub const TX_CHAR_UUID: u128 = 0x37145b00_442d_4a94_917f_8f42c5da28e4;
/// RX: data central → peripheral, WRITE and WRITE_NO_RESPONSE; the first
/// [`LABEL_LEN`]-byte write is the central's connection label.
pub const RX_CHAR_UUID: u128 = 0x37145b00_442d_4a94_917f_8f42c5da28e5;
/// IDENTITY: READ, the peripheral's one-off label of this connection.
pub const IDENTITY_CHAR_UUID: u128 = 0x37145b00_442d_4a94_917f_8f42c5da28e6;
/// AUTH_CHALLENGE: WRITE with response, the central's nonce.
pub const AUTH_CHALLENGE_CHAR_UUID: u128 = 0x37145b00_442d_4a94_917f_8f42c5da28e7;
/// AUTH_RESPONSE: NOTIFY, the peripheral's proof plus its counter nonce.
pub const AUTH_RESPONSE_CHAR_UUID: u128 = 0x37145b00_442d_4a94_917f_8f42c5da28e8;
/// AUTH_PEER_RESPONSE: WRITE with response, the central's proof.
pub const AUTH_PEER_RESPONSE_CHAR_UUID: u128 = 0x37145b00_442d_4a94_917f_8f42c5da28e9;
/// Client Characteristic Configuration Descriptor.
pub const CCCD_UUID: u128 = 0x00002902_0000_1000_8000_00805f9b34fb;

/// Width of a connection label (IDENTITY read and the first RX write). The
/// Android side takes it from `AddressWidth.BYTES`, which is the same
/// `ADDRESS_LEN`: the label is the key of a peer in [`crate::BleInbound`].
pub const LABEL_LEN: usize = ADDRESS_LEN;

/// What a central asks for right after connecting (`requestMtu(517)` on Android).
pub const REQUESTED_ATT_MTU: u16 = 517;

/// The characteristics, by role in the protocol. The radio maps a UUID to one
/// of these once, and the handshake code never sees a UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GattChar {
    /// [`TX_CHAR_UUID`].
    Tx,
    /// [`RX_CHAR_UUID`].
    Rx,
    /// [`IDENTITY_CHAR_UUID`].
    Identity,
    /// [`AUTH_CHALLENGE_CHAR_UUID`].
    AuthChallenge,
    /// [`AUTH_RESPONSE_CHAR_UUID`].
    AuthResponse,
    /// [`AUTH_PEER_RESPONSE_CHAR_UUID`].
    AuthPeerResponse,
}

impl GattChar {
    /// All six, in the order of the table in `plans/cli-ble-peer-linux.md` §1.2.
    pub const ALL: [GattChar; 6] = [
        GattChar::Tx,
        GattChar::Rx,
        GattChar::Identity,
        GattChar::AuthChallenge,
        GattChar::AuthResponse,
        GattChar::AuthPeerResponse,
    ];

    /// The 128-bit UUID of the characteristic.
    pub const fn uuid(self) -> u128 {
        match self {
            GattChar::Tx => TX_CHAR_UUID,
            GattChar::Rx => RX_CHAR_UUID,
            GattChar::Identity => IDENTITY_CHAR_UUID,
            GattChar::AuthChallenge => AUTH_CHALLENGE_CHAR_UUID,
            GattChar::AuthResponse => AUTH_RESPONSE_CHAR_UUID,
            GattChar::AuthPeerResponse => AUTH_PEER_RESPONSE_CHAR_UUID,
        }
    }

    /// The characteristic with this UUID, if it is one of ours.
    pub fn from_uuid(uuid: u128) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.uuid() == uuid)
    }
}
