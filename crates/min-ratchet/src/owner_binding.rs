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
use openmls::prelude::{
    Capabilities, Credential, Extension, ExtensionType, Extensions, GroupContext,
    RequiredCapabilitiesExtension, UnknownExtension,
};

use crate::role_registry::{Registry, ROLE_REGISTRY_EXTENSION_TYPE};
use crate::{lib_err, RatchetError};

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
    pub fn decode(bytes: &[u8]) -> Result<Self, RatchetError> {
        let bytes: &[u8; OWNER_BINDING_LEN] = bytes
            .try_into()
            .map_err(|_| RatchetError::MalformedOwnerBinding("length"))?;
        let (version, rest) = bytes.split_at(1);
        if version[0] != OWNER_BINDING_VERSION {
            return Err(RatchetError::MalformedOwnerBinding("version"));
        }
        let (sign_pub, owner_dest) = rest.split_at(ED25519_PUB_LEN);
        Ok(Self {
            sign_pub: sign_pub.try_into().map_err(lib_err)?,
            owner_dest: owner_dest.try_into().map_err(lib_err)?,
        })
    }

    /// The binding carried by GroupContext `extensions`: `None` without the
    /// extension, an error if it is present but malformed.
    pub(crate) fn from_extensions(
        extensions: &Extensions<GroupContext>,
    ) -> Result<Option<Self>, RatchetError> {
        extensions
            .unknown(OWNER_BINDING_EXTENSION_TYPE)
            .map(|extension| Self::decode(&extension.0))
            .transpose()
    }

    /// GroupContext extensions of an owned group carrying `registry`.
    ///
    /// Three entries, and the first one is not decoration: openmls refuses a
    /// GroupContextExtensions proposal that installs a non-default extension
    /// type the required capabilities do not name (valn1001,
    /// `public_group/validation.rs:617-629`), and it refuses it for every
    /// member whose leaf does not advertise that type. So the registry can
    /// only be rewritten later if the required capabilities name it now, and
    /// [`leaf_capabilities`] has to advertise the same types.
    ///
    /// `0xFF4E` is deliberately **not** required: C4 takes it out of the
    /// leaves, and a required capability cannot be dropped without one more
    /// cutover commit.
    pub(crate) fn group_context_extensions(
        &self,
        registry: &Registry,
    ) -> Result<Extensions<GroupContext>, RatchetError> {
        Extensions::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[
                    ExtensionType::Unknown(OWNER_BINDING_EXTENSION_TYPE),
                    ExtensionType::Unknown(ROLE_REGISTRY_EXTENSION_TYPE),
                ],
                &[],
                &[],
            )),
            Extension::Unknown(
                OWNER_BINDING_EXTENSION_TYPE,
                UnknownExtension(self.encode().to_vec()),
            ),
            Extension::Unknown(
                ROLE_REGISTRY_EXTENSION_TYPE,
                UnknownExtension(registry.encode()),
            ),
        ])
        .map_err(lib_err)
    }
}

/// A group is owned when its GroupContext carries the binding extension at
/// all — malformed or not — so a garbled binding cannot switch the owned-group
/// checks off.
pub(crate) fn is_owned(extensions: &Extensions<GroupContext>) -> bool {
    extensions.unknown(OWNER_BINDING_EXTENSION_TYPE).is_some()
}

/// Design R6: a leaf's credential content is its own signature key.
pub(crate) fn require_credential_is_signature_key(
    credential: &Credential,
    signature_key: &[u8],
) -> Result<(), RatchetError> {
    if credential.serialized_content() == signature_key {
        Ok(())
    } else {
        Err(RatchetError::CredentialNotSignatureKey)
    }
}

/// Capabilities of every leaf this build creates: all three extension types,
/// so a KeyPackage can join an owned group (valn0502, valn1415), carry a role
/// certificate, and satisfy the required capabilities the registry needs.
///
/// `0xFF4E` stays until C4, because the node still places certificates.
pub(crate) fn leaf_capabilities() -> Capabilities {
    Capabilities::builder()
        .extensions(vec![
            ExtensionType::Unknown(OWNER_BINDING_EXTENSION_TYPE),
            ExtensionType::Unknown(ROLE_CERT_EXTENSION_TYPE),
            ExtensionType::Unknown(ROLE_REGISTRY_EXTENSION_TYPE),
        ])
        .build()
}
