// SPDX-License-Identifier: Apache-2.0
//! TASK-637: the contact card's fountain QR loop for the phone — the
//! frames to show and the assembler the camera feeds. One codec for the
//! phone and `min card-show`: `min_node::intro_carrier`, RaptorQ inside.

use std::sync::{Arc, Mutex};

use min_node::intro_carrier::{self, QrFountainAssembler, QrOffer};

use crate::FfiError;

/// The card as the loop of fountain QR frames (`MINC2:`), in order.
#[uniffi::export]
pub fn intro_qr_fountain_frames(card: Vec<u8>) -> Result<Vec<String>, FfiError> {
    intro_carrier::qr_fountain_frames(&card).map_err(|e| FfiError::InvalidArgument(e.to_string()))
}

/// What one decoded QR text did to an [`IntroQrFountain`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum IntroQrOffer {
    /// Not a fountain frame, or one that disagrees with its card.
    Ignored,
    /// Distinct frames of the card so far, and how many usually assemble it.
    Progress {
        /// Distinct frames received.
        received: u32,
        /// Frames that usually assemble the card.
        needed: u32,
    },
    /// The whole card, its digest checked.
    Complete {
        /// The card bytes, for `intro_card_import`.
        card: Vec<u8>,
    },
    /// The frames decoded to bytes that do not match the digest.
    Corrupt,
}

impl From<QrOffer> for IntroQrOffer {
    fn from(offer: QrOffer) -> Self {
        match offer {
            QrOffer::Ignored => Self::Ignored,
            QrOffer::Progress { received, needed } => Self::Progress { received, needed },
            QrOffer::Complete(card) => Self::Complete { card },
            QrOffer::Corrupt => Self::Corrupt,
        }
    }
}

/// Collects fountain frames from the camera into cards.
#[derive(uniffi::Object, Default)]
pub struct IntroQrFountain {
    inner: Mutex<QrFountainAssembler>,
}

#[uniffi::export]
impl IntroQrFountain {
    /// An empty assembler.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// One decoded QR text, whatever it holds.
    pub fn offer(&self, text: String) -> IntroQrOffer {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.offer(&text).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_phone_codec_round_trips_through_the_boundary() {
        let card: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
        let frames = intro_qr_fountain_frames(card.clone()).unwrap();
        let asm = IntroQrFountain::new();
        let mut got = None;
        for frame in frames.iter().skip(1) {
            if let IntroQrOffer::Complete { card } = asm.offer(frame.clone()) {
                got = Some(card);
                break;
            }
        }
        assert_eq!(got, Some(card));
        assert!(intro_qr_fountain_frames(Vec::new()).is_err());
    }
}
