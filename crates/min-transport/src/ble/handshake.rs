// SPDX-License-Identifier: Apache-2.0
//! The GATT handshake of the Min BLE radio, sans-io: one value per
//! connection and role, owned by the radio task that drives that connection.
//!
//! TASK-459: a port of `BleChallengeStateMachine.kt`. The Kotlin machine keys
//! two concurrent maps by the transport address and guards every transition
//! with compare-and-set (TASK-306); here the radio owns one
//! [`CentralHandshake`] / [`PeripheralHandshake`] per connection by `&mut`,
//! so a late transition cannot outlive a forgotten connection by construction.
//!
//! Exchange (`SEC-BLE-SYMMETRIC-AUTH`, both sides sign with a one-off pair,
//! `BLE-IDENTITY-CHAR-WORLD-READABLE`):
//!
//! | central | peripheral |
//! |---|---|
//! | READ IDENTITY → the peripheral's label, [`CentralHandshake::start`] → nonce | mints the label |
//! | subscribe AUTH_RESPONSE, WRITE nonce → AUTH_CHALLENGE | [`PeripheralHandshake::on_challenge`] → NOTIFY 160 B |
//! | [`CentralHandshake::on_response`] → WRITE 128 B → AUTH_PEER_RESPONSE | [`PeripheralHandshake::on_peer_proof`] → `Authed` |
//! | WRITE own label → RX (the first 24-byte write) | [`PeripheralHandshake::on_rx_write`] → [`RxWrite::Label`] |
//!
//! **The order of the RX label is not fixed** (`plans/cli-ble-peer-linux.md`
//! §1.6 (1), TASK-461). The Android central writes it after the proof; the
//! Android peripheral, read in code, wants it before the challenge. The
//! peripheral here takes the challenge in either case — the label's content
//! is never read (`BLE-IDENTITY-CHAR-WORLD-READABLE`), so its order guards
//! nothing — and consumes the first label-sized write as the label whenever
//! it comes. The central here writes it before the challenge by default
//! ([`LabelOrder`]), which today's Android peripheral accepts.

use std::fmt;

use thiserror::Error;

use crate::ble::auth::{
    self, AuthInputError, EphemeralSignature, COMBINED_RESPONSE_LEN, NONCE_LEN, PROOF_LEN,
};
use crate::ble::profile::LABEL_LEN;

/// A connection label: the peripheral's one-off name of one GATT connection,
/// and the key of the peer in [`crate::BleInbound`].
pub type Label = [u8; LABEL_LEN];

/// The randomness and signatures the handshake needs, injected so a test can
/// replay fixed vectors ([`SystemCrypto`] in production).
pub trait HandshakeCrypto {
    /// A fresh nonce (the central's challenge, the peripheral's counter nonce).
    fn nonce(&mut self) -> [u8; NONCE_LEN];
    /// Sign `nonce` with a one-off pair ([`auth::ephemeral_sign`]).
    fn sign(&mut self, nonce: &[u8; NONCE_LEN]) -> EphemeralSignature;
}

/// The OS CSPRNG and [`auth::ephemeral_sign`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCrypto;

impl HandshakeCrypto for SystemCrypto {
    fn nonce(&mut self) -> [u8; NONCE_LEN] {
        rand::random()
    }

    fn sign(&mut self, nonce: &[u8; NONCE_LEN]) -> EphemeralSignature {
        auth::ephemeral_sign(nonce)
    }
}

/// When the central writes its own label to RX.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LabelOrder {
    /// Before the challenge: today's Android peripheral, read in code, rejects
    /// a challenge that comes first (TASK-461). The default.
    #[default]
    BeforeChallenge,
    /// After the proof, as the Android central does. For the field arm that
    /// tells whether the phone's peripheral really rejects this order.
    AfterProof,
}

/// Why a handshake step was refused. Every refusal means "drop the link".
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HandshakeError {
    /// The IDENTITY value is not a label.
    #[error("identity value is {got} B, expected {LABEL_LEN}")]
    LabelLen {
        /// What was read.
        got: usize,
    },
    /// The challenge is not a nonce.
    #[error("challenge is {got} B, expected {NONCE_LEN}")]
    NonceLen {
        /// What was written.
        got: usize,
    },
    /// AUTH_RESPONSE has the wrong width.
    #[error("response is {got} B, expected {COMBINED_RESPONSE_LEN}")]
    ResponseLen {
        /// What was notified.
        got: usize,
    },
    /// AUTH_PEER_RESPONSE has the wrong width.
    #[error("peer proof is {got} B, expected {PROOF_LEN}")]
    ProofLen {
        /// What was written.
        got: usize,
    },
    /// The step came in a state that does not expect it.
    #[error("{step} in state={state}")]
    OutOfOrder {
        /// The step.
        step: &'static str,
        /// The state it met.
        state: &'static str,
    },
    /// The signature does not verify.
    #[error("Ed25519 verify failed")]
    BadSignature,
    /// The key bytes are not a key.
    #[error("verify input: {0}")]
    Input(#[from] AuthInputError),
}

fn check_proof(proof: &EphemeralSignature, nonce: &[u8; NONCE_LEN]) -> Result<(), HandshakeError> {
    match auth::verify(&proof.ed_pub, &proof.x25519_pub, nonce, &proof.sig)? {
        true => Ok(()),
        false => Err(HandshakeError::BadSignature),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CentralState {
    AwaitingResponse { nonce: [u8; NONCE_LEN] },
    Authed,
    Failed,
}

/// The central side of one connection.
#[derive(Debug, Clone)]
pub struct CentralHandshake {
    peer_label: Label,
    state: CentralState,
}

impl CentralHandshake {
    /// The IDENTITY value was read. Returns the machine and the nonce to write
    /// to AUTH_CHALLENGE (after subscribing to AUTH_RESPONSE).
    pub fn start(
        identity_value: &[u8],
        crypto: &mut impl HandshakeCrypto,
    ) -> Result<(Self, [u8; NONCE_LEN]), HandshakeError> {
        let peer_label = Label::try_from(identity_value).map_err(|_| HandshakeError::LabelLen {
            got: identity_value.len(),
        })?;
        let nonce = crypto.nonce();
        Ok((
            Self {
                peer_label,
                state: CentralState::AwaitingResponse { nonce },
            },
            nonce,
        ))
    }

    /// The AUTH_RESPONSE notify came. On success the peripheral has proven its
    /// pair; returns our proof over its counter nonce, to write to
    /// AUTH_PEER_RESPONSE.
    pub fn on_response(
        &mut self,
        response: &[u8],
        crypto: &mut impl HandshakeCrypto,
    ) -> Result<[u8; PROOF_LEN], HandshakeError> {
        let CentralState::AwaitingResponse { nonce } = self.state else {
            return Err(HandshakeError::OutOfOrder {
                step: "response",
                state: self.state_name(),
            });
        };
        let result = Self::check_response(response, &nonce, crypto);
        self.state = match result {
            Ok(_) => CentralState::Authed,
            Err(_) => CentralState::Failed,
        };
        result
    }

    fn check_response(
        response: &[u8],
        nonce: &[u8; NONCE_LEN],
        crypto: &mut impl HandshakeCrypto,
    ) -> Result<[u8; PROOF_LEN], HandshakeError> {
        if response.len() != COMBINED_RESPONSE_LEN {
            return Err(HandshakeError::ResponseLen {
                got: response.len(),
            });
        }
        let theirs =
            EphemeralSignature::from_proof(response).ok_or(HandshakeError::ResponseLen {
                got: response.len(),
            })?;
        check_proof(&theirs, nonce)?;
        let mut peer_nonce = [0u8; NONCE_LEN];
        peer_nonce.copy_from_slice(&response[PROOF_LEN..]);
        Ok(crypto.sign(&peer_nonce).to_proof())
    }

    /// The peripheral's label, once it has proven its pair on this connection.
    pub fn authed_label(&self) -> Option<Label> {
        (self.state == CentralState::Authed).then_some(self.peer_label)
    }

    /// The label read from IDENTITY, proven or not (for the log).
    pub fn peer_label(&self) -> Label {
        self.peer_label
    }

    /// The state, for the log.
    pub fn state_name(&self) -> &'static str {
        match self.state {
            CentralState::AwaitingResponse { .. } => "AwaitingResponse",
            CentralState::Authed => "Authed",
            CentralState::Failed => "Failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PeripheralState {
    AwaitingChallenge,
    AwaitingPeerProof { peer_nonce: [u8; NONCE_LEN] },
    Authed,
    Failed,
}

/// What an RX write is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxWrite {
    /// The central's label (the first label-sized write); consumed, its
    /// content is not read.
    Label,
    /// Data of an authenticated link: hand the chunk on under this label.
    Data(Label),
    /// Data before `Authed`: drop.
    DropPreAuth,
}

impl fmt::Display for RxWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RxWrite::Label => "label",
            RxWrite::Data(_) => "data",
            RxWrite::DropPreAuth => "drop-pre-auth",
        })
    }
}

/// The peripheral side of one connection. Its key is the label it minted
/// for the connection and serves on IDENTITY.
#[derive(Debug, Clone)]
pub struct PeripheralHandshake {
    label: Label,
    label_write_seen: bool,
    state: PeripheralState,
}

impl PeripheralHandshake {
    /// A connection with our own one-off `label`.
    pub fn new(label: Label) -> Self {
        Self {
            label,
            label_write_seen: false,
            state: PeripheralState::AwaitingChallenge,
        }
    }

    /// A write to RX. The first label-sized one is the label, in any state —
    /// before the challenge or after the proof (TASK-461). The rule is the
    /// Android peripheral's (`known == null && value.size == ID_LEN`); the
    /// price is that a central which never sends a label and whose first
    /// chunk is exactly label-sized loses that chunk.
    pub fn on_rx_write(&mut self, value: &[u8]) -> RxWrite {
        if !self.label_write_seen && value.len() == LABEL_LEN {
            self.label_write_seen = true;
            return RxWrite::Label;
        }
        match self.state {
            PeripheralState::Authed => RxWrite::Data(self.label),
            _ => RxWrite::DropPreAuth,
        }
    }

    /// A write to AUTH_CHALLENGE. Returns the AUTH_RESPONSE value to notify:
    /// our proof over the nonce plus a counter nonce for the central.
    pub fn on_challenge(
        &mut self,
        nonce: &[u8],
        crypto: &mut impl HandshakeCrypto,
    ) -> Result<[u8; COMBINED_RESPONSE_LEN], HandshakeError> {
        if self.state != PeripheralState::AwaitingChallenge {
            return Err(HandshakeError::OutOfOrder {
                step: "challenge",
                state: self.state_name(),
            });
        }
        let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else {
            self.state = PeripheralState::Failed;
            return Err(HandshakeError::NonceLen { got: nonce.len() });
        };
        let ours = crypto.sign(&nonce);
        let peer_nonce = crypto.nonce();
        let mut response = [0u8; COMBINED_RESPONSE_LEN];
        response[..PROOF_LEN].copy_from_slice(&ours.to_proof());
        response[PROOF_LEN..].copy_from_slice(&peer_nonce);
        self.state = PeripheralState::AwaitingPeerProof { peer_nonce };
        Ok(response)
    }

    /// A write to AUTH_PEER_RESPONSE: the central proves its pair over our
    /// counter nonce. Only now is the link `Authed`.
    pub fn on_peer_proof(&mut self, proof: &[u8]) -> Result<(), HandshakeError> {
        let PeripheralState::AwaitingPeerProof { peer_nonce } = self.state else {
            return Err(HandshakeError::OutOfOrder {
                step: "peer proof",
                state: self.state_name(),
            });
        };
        let result = if proof.len() != PROOF_LEN {
            Err(HandshakeError::ProofLen { got: proof.len() })
        } else {
            EphemeralSignature::from_proof(proof)
                .ok_or(HandshakeError::ProofLen { got: proof.len() })
                .and_then(|theirs| check_proof(&theirs, &peer_nonce))
        };
        self.state = match result {
            Ok(()) => PeripheralState::Authed,
            Err(_) => PeripheralState::Failed,
        };
        result
    }

    /// Whether the central has proven its pair.
    pub fn is_authed(&self) -> bool {
        self.state == PeripheralState::Authed
    }

    /// Our label of this connection.
    pub fn label(&self) -> Label {
        self.label
    }

    /// Whether the central's label write has come.
    pub fn label_write_seen(&self) -> bool {
        self.label_write_seen
    }

    /// The state, for the log.
    pub fn state_name(&self) -> &'static str {
        match self.state {
            PeripheralState::AwaitingChallenge => "AwaitingChallenge",
            PeripheralState::AwaitingPeerProof { .. } => "AwaitingPeerProof",
            PeripheralState::Authed => "Authed",
            PeripheralState::Failed => "Failed",
        }
    }
}

#[cfg(test)]
mod tests;
