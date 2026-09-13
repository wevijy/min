//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: the group owner, bound inside the
//! MLS GroupContext.
//!
//! A newcomer used to learn the owner from a separate LXMF field
//! (`min:welcome_owner_sig`, 2108 B per burst) that was signed over the
//! Welcome but did not authenticate its own hybrid key halves. The binding
//! replaces it with 57 B inside the GroupContext: every member holds the same
//! bytes, the GroupInfo signature and the tree hash cover them, and a joiner
//! reads them from the verified `StagedWelcome`, never from the unverified
//! GroupInfo.
//!
//! Wire form of the extension payload:
//! `version (1) ‖ owner Ed25519 signature key (32) ‖ owner LXMF dest (24)`.

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN};
use openmls::prelude::{Capabilities, ExtensionType};

use crate::RatchetError;

/// GroupContext extension type carrying [`OwnerBinding`] (RFC 9420 §17.3
/// private-use range `0xFF00..=0xFFFF`).
pub const OWNER_BINDING_EXTENSION_TYPE: u16 = 0xFF4D;

/// LeafNode extension type reserved for owner-signed role certificates (M2).
///
/// Advertised in every leaf's capabilities from M1 on: a leaf may carry an
/// extension only if its own capabilities list the type, so advertising it
/// now spares M2 a second hard cutover.
pub const ROLE_CERT_EXTENSION_TYPE: u16 = 0xFF4E;

/// The only binding version this build reads or writes.
pub const OWNER_BINDING_VERSION: u8 = 1;

/// Exact payload length of an encoded [`OwnerBinding`].
pub const OWNER_BINDING_LEN: usize = 1 + ED25519_PUB_LEN + ADDRESS_LEN;

/// Who owns the group: the owner's MLS signature key and the LXMF dest the
/// owner commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerBinding {
    /// Ed25519 signature key of the owner's leaf.
    pub sign_pub: [u8; ED25519_PUB_LEN],
    /// LXMF delivery dest of the owner.
    pub owner_dest: [u8; ADDRESS_LEN],
}

impl OwnerBinding {
    /// Encodes the binding as the extension payload.
    pub fn encode(&self) -> [u8; OWNER_BINDING_LEN] {
        let mut out = [0u8; OWNER_BINDING_LEN];
        out[0] = OWNER_BINDING_VERSION;
        out[1..1 + ED25519_PUB_LEN].copy_from_slice(&self.sign_pub);
        out[1 + ED25519_PUB_LEN..].copy_from_slice(&self.owner_dest);
        out
    }

    /// Decodes an extension payload; any length other than
    /// [`OWNER_BINDING_LEN`] or any version other than
    /// [`OWNER_BINDING_VERSION`] is rejected.
    pub fn decode(_bytes: &[u8]) -> Result<Self, RatchetError> {
        // GROUP-BURST S1 stub: S2 implements the codec.
        Err(RatchetError::MalformedOwnerBinding("not implemented"))
    }
}

/// Capabilities of every leaf this build creates: both extension types, so
/// a KeyPackage can join an owned group (valn0502, valn1415) and later carry
/// a role certificate.
pub(crate) fn leaf_capabilities() -> Capabilities {
    Capabilities::builder()
        .extensions(vec![
            ExtensionType::Unknown(OWNER_BINDING_EXTENSION_TYPE),
            ExtensionType::Unknown(ROLE_CERT_EXTENSION_TYPE),
        ])
        .build()
}
