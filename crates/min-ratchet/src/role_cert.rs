//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` (M2): owner-signed role
//! certificates carried in a member's own MLS leaf.
//!
//! A newcomer has to check an admin's right to invite while knowing nothing
//! about the group's roles. The owner signs a certificate that names the
//! admin's signature key and LXMF dest; the admin places it in a LeafNode
//! extension of his own leaf with the commit that adds a member. Members
//! applying that commit and the newcomer reading the Welcome's tree then
//! check the same bytes.
//!
//! Wire form of the extension payload:
//! `version (1) ‖ subject LXMF dest (24) ‖ role (1) ‖ role_ts f64 BE (8) ‖
//! not_after u64 BE (8) ‖ Ed25519 signature (64)`.
//!
//! Signed message: `label ‖ u32 BE len(group_id) ‖ group_id ‖ subject
//! signature key (32) ‖ subject dest (24) ‖ role (1) ‖ role_ts (8) ‖
//! not_after (8)`. The group id and the subject key are signed but not
//! carried, so a certificate copied into another leaf or another group no
//! longer verifies.

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN, ED25519_SIG_LEN};
use openmls::group::MlsGroup;
use openmls::prelude::{
    Capabilities, Credential, ExtensionType, Extensions, LeafNode, LeafNodeIndex, ParentNode,
};
use openmls::treesync::LeafNodeSource;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize as _, Serialize as _, TlsDeserialize, TlsSize, VLBytes};

use crate::owner_binding::{OwnerBinding, ROLE_CERT_EXTENSION_TYPE};
use crate::{codec_err, lib_err, LeafRoleCert, RatchetError};

/// The only certificate version this build reads or writes.
pub const ROLE_CERT_VERSION: u8 = 1;

/// Exact payload length of an encoded [`RoleCert`].
pub const ROLE_CERT_LEN: usize = SIGNED_FIELDS_LEN + ED25519_SIG_LEN;

/// `version ‖ subject_dest ‖ role ‖ role_ts ‖ not_after`.
const SIGNED_FIELDS_LEN: usize = 1 + ADDRESS_LEN + 1 + 8 + 8;

/// `not_after` of a certificate that never expires.
///
/// Certificates are issued without expiry today; revocation is a Kick. The
/// field stays on the wire with this value so that a finite lifetime needs
/// no format cutover. Verification does not read it.
pub const ROLE_CERT_NO_EXPIRY: u64 = u64::MAX;

/// Domain label of the signed message.
const ROLE_CERT_SIGNATURE_LABEL: &[u8] = b"min-group-role-cert-v1";

/// The role a certificate grants. Byte values match the node's role byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertRole {
    /// Co-owner. Carried by the format, not issued today.
    Owner,
    /// Admin.
    Admin,
}

impl CertRole {
    /// Wire byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Owner => 0,
            Self::Admin => 1,
        }
    }

    /// Role for a wire byte; `None` for any role a certificate cannot grant.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Owner),
            1 => Some(Self::Admin),
            _ => None,
        }
    }
}

/// An owner-signed statement that `subject_dest` holds `role` since
/// `role_ts`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RoleCert {
    /// LXMF dest of the subject, the key the node's role table uses.
    pub subject_dest: [u8; ADDRESS_LEN],
    /// Granted role.
    pub role: CertRole,
    /// Timestamp of the role-table record the certificate reflects.
    pub role_ts: f64,
    /// Expiry; [`ROLE_CERT_NO_EXPIRY`] for every certificate issued today.
    pub not_after: u64,
    /// Ed25519 signature of the owner binding's key over
    /// [`RoleCert::signed_message`].
    pub signature: [u8; ED25519_SIG_LEN],
}

impl RoleCert {
    /// Encodes the certificate as the extension payload.
    pub fn encode(&self) -> [u8; ROLE_CERT_LEN] {
        let mut out = [0u8; ROLE_CERT_LEN];
        out[..SIGNED_FIELDS_LEN].copy_from_slice(&self.signed_fields());
        out[SIGNED_FIELDS_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Decodes an extension payload. Rejects any length other than
    /// [`ROLE_CERT_LEN`], any version other than [`ROLE_CERT_VERSION`], a
    /// role byte a certificate cannot carry and a non-finite `role_ts`.
    pub fn decode(bytes: &[u8]) -> Result<Self, RatchetError> {
        let bytes: &[u8; ROLE_CERT_LEN] = bytes
            .try_into()
            .map_err(|_| RatchetError::MalformedRoleCert("length"))?;
        let (version, rest) = bytes.split_at(1);
        if version[0] != ROLE_CERT_VERSION {
            return Err(RatchetError::MalformedRoleCert("version"));
        }
        let (subject_dest, rest) = rest.split_at(ADDRESS_LEN);
        let (role, rest) = rest.split_at(1);
        let (role_ts, rest) = rest.split_at(8);
        let (not_after, signature) = rest.split_at(8);
        let role = CertRole::from_u8(role[0]).ok_or(RatchetError::MalformedRoleCert("role"))?;
        let role_ts = f64::from_be_bytes(role_ts.try_into().map_err(lib_err)?);
        if !role_ts.is_finite() {
            return Err(RatchetError::MalformedRoleCert("role_ts"));
        }
        Ok(Self {
            subject_dest: subject_dest.try_into().map_err(lib_err)?,
            role,
            role_ts,
            not_after: u64::from_be_bytes(not_after.try_into().map_err(lib_err)?),
            signature: signature.try_into().map_err(lib_err)?,
        })
    }

    /// The bytes the owner signs for this certificate in `group_id` about
    /// the leaf whose signature key is `subject_signature_key`.
    pub fn signed_message(&self, group_id: &[u8], subject_signature_key: &[u8]) -> Vec<u8> {
        let fields = self.signed_fields();
        let group_id_len = u32::try_from(group_id.len()).unwrap_or(u32::MAX);
        let mut message = Vec::with_capacity(
            ROLE_CERT_SIGNATURE_LABEL.len()
                + 4
                + group_id.len()
                + subject_signature_key.len()
                + fields.len()
                - 1,
        );
        message.extend_from_slice(ROLE_CERT_SIGNATURE_LABEL);
        message.extend_from_slice(&group_id_len.to_be_bytes());
        message.extend_from_slice(group_id);
        message.extend_from_slice(subject_signature_key);
        // The version byte is implied by the label.
        message.extend_from_slice(&fields[1..]);
        message
    }

    /// Checks the signature of the binding's owner key over this certificate
    /// for `group_id` and the leaf key `subject_signature_key`.
    pub fn verify(
        &self,
        group_id: &[u8],
        subject_signature_key: &[u8],
        binding: &OwnerBinding,
    ) -> Result<(), RatchetError> {
        self.verify_against_key(group_id, subject_signature_key, &binding.sign_pub)
    }

    /// `GROUP-OWNERSHIP-CONTINUITY`: checks the signature of an arbitrary
    /// Ed25519 key over this certificate — the primitive [`Self::verify`]
    /// (pass A, against the owner binding) and the two-pass co-owner walk
    /// (pass B, against a co-owner's key) both build on.
    pub fn verify_against_key(
        &self,
        group_id: &[u8],
        subject_signature_key: &[u8],
        signer_key: &[u8; ED25519_PUB_LEN],
    ) -> Result<(), RatchetError> {
        if subject_signature_key.len() != ED25519_PUB_LEN {
            return Err(RatchetError::InvalidRoleCert);
        }
        OpenMlsRustCrypto::default()
            .crypto()
            .verify_signature(
                SignatureScheme::ED25519,
                &self.signed_message(group_id, subject_signature_key),
                signer_key,
                &self.signature,
            )
            .map_err(|_| RatchetError::InvalidRoleCert)
    }

    /// `GROUP-OWNERSHIP-CONTINUITY`: two-level trust walk. Pass A is
    /// [`Self::verify`] against the owner binding directly — an owner-issued
    /// certificate of either role. Pass B, tried only when pass A fails and
    /// only for a certificate that does **not** claim `role: Owner`, checks
    /// against every key in `co_owner_keys` — a co-owner's delegated Admin
    /// certificate. The depth rule lives here: a certificate that verifies
    /// only in pass B can never carry `Owner` (a co-owner cannot mint
    /// another co-owner), independent of what byte the wire carries.
    pub fn verify_delegatable(
        &self,
        group_id: &[u8],
        subject_signature_key: &[u8],
        binding: &OwnerBinding,
        co_owner_keys: &[Vec<u8>],
    ) -> Result<(), RatchetError> {
        if self
            .verify(group_id, subject_signature_key, binding)
            .is_ok()
        {
            return Ok(());
        }
        if self.role == CertRole::Owner {
            return Err(RatchetError::InvalidRoleCert);
        }
        for key in co_owner_keys {
            let Ok(key) = <&[u8] as TryInto<[u8; ED25519_PUB_LEN]>>::try_into(key.as_slice())
            else {
                continue;
            };
            if self
                .verify_against_key(group_id, subject_signature_key, &key)
                .is_ok()
            {
                return Ok(());
            }
        }
        Err(RatchetError::InvalidRoleCert)
    }

    /// Everything but the signature, in wire order.
    fn signed_fields(&self) -> [u8; SIGNED_FIELDS_LEN] {
        let mut out = [0u8; SIGNED_FIELDS_LEN];
        out[0] = ROLE_CERT_VERSION;
        let (dest, rest) = out[1..].split_at_mut(ADDRESS_LEN);
        dest.copy_from_slice(&self.subject_dest);
        let (role, rest) = rest.split_at_mut(1);
        role[0] = self.role.to_u8();
        let (role_ts, not_after) = rest.split_at_mut(8);
        role_ts.copy_from_slice(&self.role_ts.to_be_bytes());
        not_after.copy_from_slice(&self.not_after.to_be_bytes());
        out
    }
}

/// Design R7b for one leaf of an owned group: the leaf carries no extension
/// but a role certificate, and a carried certificate decodes and verifies —
/// against the owner binding, or (`GROUP-OWNERSHIP-CONTINUITY`, non-`Owner`
/// roles only) against one of `co_owner_keys` — for `signature_key`, the
/// leaf's own key. Returns that certificate.
///
/// The allowlist keeps members from inflating their leaves, which every
/// later Welcome carries, and keeps the one extension the gates read
/// well-formed wherever it is.
pub(crate) fn leaf_role_cert(
    extensions: &Extensions<LeafNode>,
    group_id: &[u8],
    signature_key: &[u8],
    binding: &OwnerBinding,
    co_owner_keys: &[Vec<u8>],
) -> Result<Option<RoleCert>, RatchetError> {
    for extension in extensions.iter() {
        let extension_type = extension.extension_type();
        if extension_type != ExtensionType::Unknown(ROLE_CERT_EXTENSION_TYPE) {
            return Err(RatchetError::ForbiddenLeafExtension(u16::from(
                extension_type,
            )));
        }
    }
    let Some(payload) = extensions.unknown(ROLE_CERT_EXTENSION_TYPE) else {
        return Ok(None);
    };
    let cert = RoleCert::decode(&payload.0)?;
    cert.verify_delegatable(group_id, signature_key, binding, co_owner_keys)?;
    Ok(Some(cert))
}

/// `GROUP-OWNERSHIP-CONTINUITY`, pass A: signing keys of every leaf whose
/// certificate verifies directly against the owner binding and grants
/// `role: Owner` — the trust root pass B (in [`leaf_role_cert`] via
/// [`RoleCert::verify_delegatable`]) walks. A leaf with no certificate, a
/// malformed one, or one that does not verify against the binding is simply
/// not a co-owner key candidate here; the fail-closed allowlist/decode check
/// still runs on every leaf in the main pass below.
pub(crate) fn tree_co_owner_keys(
    group: &MlsGroup,
    binding: &OwnerBinding,
) -> Result<Vec<Vec<u8>>, RatchetError> {
    let group_id = group.group_id().as_slice();
    let mut keys = Vec::new();
    for (_, leaf) in tree_leaves(group)? {
        let Some(payload) = leaf.extensions.unknown(ROLE_CERT_EXTENSION_TYPE) else {
            continue;
        };
        let Ok(cert) = RoleCert::decode(&payload.0) else {
            continue;
        };
        if cert.role == CertRole::Owner
            && cert
                .verify(group_id, leaf.signature_key.as_slice(), binding)
                .is_ok()
        {
            keys.push(leaf.signature_key.as_slice().to_vec());
        }
    }
    Ok(keys)
}

/// R7b over every leaf of `group`'s tree; returns the certificates found.
/// Two-level trust (`GROUP-OWNERSHIP-CONTINUITY`): pass A first, over the
/// whole tree, to find every co-owner key, then every leaf against pass A
/// plus those keys.
pub(crate) fn tree_role_certs(
    group: &MlsGroup,
    binding: &OwnerBinding,
) -> Result<Vec<LeafRoleCert>, RatchetError> {
    let group_id = group.group_id().as_slice();
    let co_owner_keys = tree_co_owner_keys(group, binding)?;
    let mut certs = Vec::new();
    for (_, leaf) in tree_leaves(group)? {
        if let Some(cert) = leaf_role_cert(
            &leaf.extensions,
            group_id,
            leaf.signature_key.as_slice(),
            binding,
            &co_owner_keys,
        )? {
            certs.push(LeafRoleCert {
                signature_key: leaf.signature_key.as_slice().to_vec(),
                cert,
            });
        }
    }
    Ok(certs)
}

/// R7b for the current leaf at `index` of `group`'s tree; returns its
/// certificate.
pub(crate) fn tree_leaf_role_cert(
    group: &MlsGroup,
    index: LeafNodeIndex,
    binding: &OwnerBinding,
) -> Result<Option<RoleCert>, RatchetError> {
    let group_id = group.group_id().as_slice();
    let co_owner_keys = tree_co_owner_keys(group, binding)?;
    match tree_leaves(group)?
        .into_iter()
        .find(|(leaf_index, _)| *leaf_index == index.u32())
    {
        Some((_, leaf)) => leaf_role_cert(
            &leaf.extensions,
            group_id,
            leaf.signature_key.as_slice(),
            binding,
            &co_owner_keys,
        ),
        None => Ok(None),
    }
}

/// A leaf of an exported ratchet tree, read back field by field.
///
/// openmls exposes the extensions of our own leaf and of an UpdatePath leaf,
/// but not of other members' current leaves; the exported tree carries them
/// in its TLS encoding (RFC 9420 §7.2), so this mirrors that layout.
#[derive(TlsDeserialize, TlsSize)]
struct TreeLeaf {
    _encryption_key: VLBytes,
    signature_key: VLBytes,
    _credential: Credential,
    _capabilities: Capabilities,
    _leaf_node_source: LeafNodeSource,
    extensions: Extensions<LeafNode>,
    _signature: VLBytes,
}

/// A node of an exported ratchet tree (RFC 9420 §7.8 `Node`).
#[derive(TlsDeserialize, TlsSize)]
#[repr(u8)]
enum TreeNode {
    #[tls_codec(discriminant = 1)]
    Leaf(Box<TreeLeaf>),
    #[tls_codec(discriminant = 2)]
    Parent(Box<ParentNode>),
}

/// Full leaves of `group`'s tree with their leaf indices.
fn tree_leaves(group: &MlsGroup) -> Result<Vec<(u32, TreeLeaf)>, RatchetError> {
    let bytes = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .map_err(codec_err)?;
    let nodes = Vec::<Option<TreeNode>>::tls_deserialize_exact(bytes).map_err(codec_err)?;
    let mut leaves = Vec::new();
    for (node_index, node) in nodes.into_iter().enumerate() {
        if let Some(TreeNode::Leaf(leaf)) = node {
            let leaf_index = u32::try_from(node_index / 2).map_err(lib_err)?;
            leaves.push((leaf_index, *leaf));
        }
    }
    Ok(leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    const GROUP_ID: &[u8] = b"group-a";
    const SUBJECT_DEST: [u8; ADDRESS_LEN] = [0xB0; ADDRESS_LEN];

    struct Scene {
        owner: PrivateIdentity,
        binding: OwnerBinding,
        subject_key: Vec<u8>,
    }

    fn scene() -> Scene {
        let owner = PrivateIdentity::generate();
        let binding = OwnerBinding {
            sign_pub: owner.public().sign_pub_bytes(),
            owner_dest: [0xA0; ADDRESS_LEN],
        };
        let subject_key = PrivateIdentity::generate()
            .public()
            .sign_pub_bytes()
            .to_vec();
        Scene {
            owner,
            binding,
            subject_key,
        }
    }

    fn signed_by(signer: &PrivateIdentity, group_id: &[u8], subject_key: &[u8]) -> RoleCert {
        let mut cert = RoleCert {
            subject_dest: SUBJECT_DEST,
            role: CertRole::Admin,
            role_ts: 1_700_000_000.25,
            not_after: ROLE_CERT_NO_EXPIRY,
            signature: [0u8; ED25519_SIG_LEN],
        };
        cert.signature = signer.sign(&cert.signed_message(group_id, subject_key));
        cert
    }

    #[test]
    fn a_certificate_round_trips_through_its_wire_form() {
        let s = scene();
        for role in [CertRole::Admin, CertRole::Owner] {
            let mut cert = signed_by(&s.owner, GROUP_ID, &s.subject_key);
            cert.role = role;
            let bytes = cert.encode();
            assert_eq!(bytes.len(), ROLE_CERT_LEN);
            assert_eq!(bytes[0], ROLE_CERT_VERSION);
            assert_eq!(RoleCert::decode(&bytes).expect("decodes"), cert);
        }
    }

    #[test]
    fn no_expiry_is_written_explicitly() {
        let s = scene();
        let bytes = signed_by(&s.owner, GROUP_ID, &s.subject_key).encode();
        let not_after = &bytes[1 + ADDRESS_LEN + 1 + 8..1 + ADDRESS_LEN + 1 + 8 + 8];
        assert_eq!(not_after, u64::MAX.to_be_bytes());
    }

    #[test]
    fn malformed_payloads_are_rejected_by_reason() {
        let s = scene();
        let good = signed_by(&s.owner, GROUP_ID, &s.subject_key).encode();
        let reason = |bytes: &[u8]| match RoleCert::decode(bytes) {
            Err(RatchetError::MalformedRoleCert(reason)) => reason,
            other => panic!("expected MalformedRoleCert, got {other:?}"),
        };

        assert_eq!(reason(&good[..ROLE_CERT_LEN - 1]), "length");
        let mut longer = good.to_vec();
        longer.push(0);
        assert_eq!(reason(&longer), "length");

        let mut version = good;
        version[0] = ROLE_CERT_VERSION + 1;
        assert_eq!(reason(&version), "version");

        let mut member = good;
        member[1 + ADDRESS_LEN] = 2;
        assert_eq!(reason(&member), "role");

        let mut nan = good;
        nan[1 + ADDRESS_LEN + 1..1 + ADDRESS_LEN + 1 + 8]
            .copy_from_slice(&f64::NAN.to_bits().to_be_bytes());
        assert_eq!(reason(&nan), "role_ts");
    }

    #[test]
    fn the_owner_signature_verifies_for_its_group_and_leaf_key() {
        let s = scene();
        signed_by(&s.owner, GROUP_ID, &s.subject_key)
            .verify(GROUP_ID, &s.subject_key, &s.binding)
            .expect("control: the owner's certificate verifies");
    }

    #[test]
    fn a_delegated_admin_certificate_verifies_against_a_co_owner_key() {
        let s = scene();
        let co_owner = PrivateIdentity::generate();
        let co_owner_key = co_owner.public().sign_pub_bytes().to_vec();
        let delegated = signed_by(&co_owner, GROUP_ID, &s.subject_key);
        assert!(
            delegated
                .verify(GROUP_ID, &s.subject_key, &s.binding)
                .is_err(),
            "control: pass A alone does not see a co-owner's signature",
        );
        delegated
            .verify_delegatable(GROUP_ID, &s.subject_key, &s.binding, &[co_owner_key])
            .expect("pass B verifies against the co-owner's key");
    }

    #[test]
    fn the_depth_rule_refuses_a_pass_b_owner_certificate() {
        let s = scene();
        let co_owner = PrivateIdentity::generate();
        let co_owner_key = co_owner.public().sign_pub_bytes().to_vec();
        let mut forged_co_owner = signed_by(&co_owner, GROUP_ID, &s.subject_key);
        forged_co_owner.role = CertRole::Owner;
        // Editing `role` after signing breaks the signature too (the field
        // is signed) — resign so this exercises the depth rule, not just a
        // tampered-signature rejection.
        forged_co_owner.signature =
            co_owner.sign(&forged_co_owner.signed_message(GROUP_ID, &s.subject_key));
        let result = forged_co_owner.verify_delegatable(
            GROUP_ID,
            &s.subject_key,
            &s.binding,
            &[co_owner_key],
        );
        assert!(
            matches!(result, Err(RatchetError::InvalidRoleCert)),
            "a co-owner minted another co-owner: {result:?}",
        );
    }

    #[test]
    fn a_signer_outside_the_binding_and_the_co_owner_list_does_not_verify() {
        let s = scene();
        let stranger = PrivateIdentity::generate();
        let real_co_owner_key = PrivateIdentity::generate()
            .public()
            .sign_pub_bytes()
            .to_vec();
        let cert = signed_by(&stranger, GROUP_ID, &s.subject_key);
        let result =
            cert.verify_delegatable(GROUP_ID, &s.subject_key, &s.binding, &[real_co_owner_key]);
        assert!(matches!(result, Err(RatchetError::InvalidRoleCert)));
    }

    #[test]
    fn a_certificate_does_not_verify_outside_what_it_was_signed_for() {
        let s = scene();
        let cert = signed_by(&s.owner, GROUP_ID, &s.subject_key);
        let other_key = PrivateIdentity::generate()
            .public()
            .sign_pub_bytes()
            .to_vec();
        let rejected =
            |result: Result<(), RatchetError>| matches!(result, Err(RatchetError::InvalidRoleCert));

        assert!(
            rejected(cert.verify(b"group-b", &s.subject_key, &s.binding)),
            "another group"
        );
        assert!(
            rejected(cert.verify(GROUP_ID, &other_key, &s.binding)),
            "another leaf key"
        );
        assert!(
            rejected(cert.verify(GROUP_ID, &s.subject_key[..31], &s.binding)),
            "a truncated leaf key"
        );

        let self_signed = signed_by(&PrivateIdentity::generate(), GROUP_ID, &s.subject_key);
        assert!(
            rejected(self_signed.verify(GROUP_ID, &s.subject_key, &s.binding)),
            "a key other than the binding's"
        );

        let mut promoted = cert;
        promoted.role = CertRole::Owner;
        assert!(
            rejected(promoted.verify(GROUP_ID, &s.subject_key, &s.binding)),
            "an edited role"
        );
        let mut redirected = cert;
        redirected.subject_dest = [0xC0; ADDRESS_LEN];
        assert!(
            rejected(redirected.verify(GROUP_ID, &s.subject_key, &s.binding)),
            "an edited subject dest"
        );
        let mut backdated = cert;
        backdated.role_ts += 1.0;
        assert!(
            rejected(backdated.verify(GROUP_ID, &s.subject_key, &s.binding)),
            "an edited role_ts"
        );
        let mut expiring = cert;
        expiring.not_after = 1;
        assert!(
            rejected(expiring.verify(GROUP_ID, &s.subject_key, &s.binding)),
            "an edited not_after"
        );
    }
}
