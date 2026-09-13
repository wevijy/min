//! Shared helpers for `min-ratchet` integration tests.
//!
//! [`RawMember`] is a group participant driven through `openmls` directly,
//! bypassing every check `min-ratchet` adds on top. It plays the modified
//! client: the adversary does not call our API, so tests of our checks must
//! not build the attack through it either.
//!
//! `common/mod.rs` rather than `common.rs`: a top-level file in `tests/`
//! would be built as one more test target. `dead_code` is allowed because
//! each test binary uses its own subset of the helpers.

#![allow(dead_code)]

use min_ratchet::owner_binding::{OWNER_BINDING_EXTENSION_TYPE, ROLE_CERT_EXTENSION_TYPE};
use min_ratchet::BASELINE_CIPHERSUITE;
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialWithKey, Extension, ExtensionType, Extensions,
    GroupContext, KeyPackage, KeyPackageIn, LeafNodeParameters, MlsGroup, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProtocolVersion, RequiredCapabilitiesExtension,
    StagedWelcome, UnknownExtension,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize as _, Serialize as _};

/// Both extension types every M1 leaf advertises.
pub const M1_EXTENSION_TYPES: [u16; 2] = [OWNER_BINDING_EXTENSION_TYPE, ROLE_CERT_EXTENSION_TYPE];

/// A group participant driven through raw `openmls`.
pub struct RawMember {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl RawMember {
    /// A participant whose credential content is its own signature key — the
    /// shape `Identity::from_min_identity` produces.
    pub fn honest() -> Self {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("signer");
        let credential_content = signer.to_public_vec();
        Self::from_parts(signer, credential_content)
    }

    /// A participant with a fresh signature key whose credential carries
    /// `credential_content` instead of that key.
    pub fn with_credential(credential_content: Vec<u8>) -> Self {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("signer");
        Self::from_parts(signer, credential_content)
    }

    fn from_parts(signer: SignatureKeyPair, credential_content: Vec<u8>) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(credential_content).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            provider,
            signer,
            credential_with_key,
            group: None,
        }
    }

    /// Ed25519 signature key of this participant.
    pub fn signature_key(&self) -> Vec<u8> {
        self.signer.to_public_vec()
    }

    /// Group id of the group this participant is in.
    pub fn group_id(&self) -> Vec<u8> {
        self.group
            .as_ref()
            .expect("raw member is in a group")
            .group_id()
            .as_slice()
            .to_vec()
    }

    /// Serialized KeyPackage whose leaf advertises exactly `extension_types`.
    pub fn keypackage(&self, extension_types: &[u16]) -> Vec<u8> {
        self.keypackage_with_leaf_extensions(extension_types, Vec::new())
    }

    /// Serialized KeyPackage whose leaf advertises `extension_types` and
    /// carries `extensions`.
    pub fn keypackage_with_leaf_extensions(
        &self,
        extension_types: &[u16],
        extensions: Vec<Extension>,
    ) -> Vec<u8> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities(extension_types))
            .leaf_node_extensions(Extensions::from_vec(extensions).expect("leaf extensions"))
            .build(
                BASELINE_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .expect("raw keypackage");
        bundle
            .key_package()
            .tls_serialize_detached()
            .expect("serialize keypackage")
    }

    /// Joins through a Welcome with openmls' own checks only.
    pub fn join(&mut self, welcome_bytes: &[u8]) {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome_bytes).expect("welcome bytes");
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
            panic!("expected a Welcome");
        };
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .expect("raw join: stage welcome");
        self.group = Some(
            staged
                .into_group(&self.provider)
                .expect("raw join: into group"),
        );
    }

    /// Adds a member; returns `(commit, welcome)`.
    pub fn add(&mut self, keypackage_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let kp = KeyPackageIn::tls_deserialize_exact(keypackage_bytes)
            .expect("keypackage bytes")
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .expect("keypackage validates");
        let group = self.group.as_mut().expect("raw member is in a group");
        let (commit, welcome, _) = group
            .add_members(&self.provider, &self.signer, &[kp])
            .expect("raw add");
        group
            .merge_pending_commit(&self.provider)
            .expect("raw add: merge");
        (serialize(&commit), serialize(&welcome))
    }

    /// Adds a member with a commit that carries no UpdatePath; returns
    /// `(commit, welcome)`.
    pub fn add_without_update(&mut self, keypackage_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let kp = KeyPackageIn::tls_deserialize_exact(keypackage_bytes)
            .expect("keypackage bytes")
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .expect("keypackage validates");
        let group = self.group.as_mut().expect("raw member is in a group");
        let (commit, welcome, _) = group
            .add_members_without_update(&self.provider, &self.signer, &[kp])
            .expect("raw path-less add");
        group
            .merge_pending_commit(&self.provider)
            .expect("raw path-less add: merge");
        (serialize(&commit), serialize(&welcome))
    }

    /// Self-update commit whose new leaf advertises `extension_types` and
    /// carries `extensions` — a modified client placing whatever it likes
    /// in its own leaf.
    pub fn self_update_with_leaf_extensions(
        &mut self,
        extension_types: &[u16],
        extensions: Vec<Extension>,
    ) -> Vec<u8> {
        let params = LeafNodeParameters::builder()
            .with_capabilities(capabilities(extension_types))
            .with_extensions(Extensions::from_vec(extensions).expect("leaf extensions"))
            .build();
        let group = self.group.as_mut().expect("raw member is in a group");
        let bundle = group
            .self_update(&self.provider, &self.signer, params)
            .expect("raw self-update with leaf extensions");
        group
            .merge_pending_commit(&self.provider)
            .expect("raw self-update with leaf extensions: merge");
        serialize(bundle.commit())
    }

    /// Self-update commit whose new leaf keeps this participant's signature
    /// key but carries `credential_content` as its credential.
    pub fn self_update_with_credential(&mut self, credential_content: Vec<u8>) -> Vec<u8> {
        let rebound = CredentialWithKey {
            credential: BasicCredential::new(credential_content).into(),
            signature_key: self.signer.to_public_vec().into(),
        };
        let params = LeafNodeParameters::builder()
            .with_credential_with_key(rebound)
            .build();
        let group = self.group.as_mut().expect("raw member is in a group");
        let bundle = group
            .self_update(&self.provider, &self.signer, params)
            .expect("raw self-update");
        group
            .merge_pending_commit(&self.provider)
            .expect("raw self-update: merge");
        serialize(bundle.commit())
    }

    /// GroupContextExtensions commit replacing the extensions with
    /// `extensions`.
    pub fn commit_group_context_extensions(&mut self, extensions: Vec<Extension>) -> Vec<u8> {
        let extensions = Extensions::<GroupContext>::from_vec(extensions).expect("extensions");
        let group = self.group.as_mut().expect("raw member is in a group");
        let (commit, _, _) = group
            .update_group_context_extensions(&self.provider, extensions, &self.signer)
            .expect("raw GCE commit");
        group
            .merge_pending_commit(&self.provider)
            .expect("raw GCE commit: merge");
        serialize(&commit)
    }
}

/// Owner-binding extension with an arbitrary payload, plus the
/// RequiredCapabilities entry openmls demands for an unknown GroupContext
/// extension inside a GCE proposal
/// (`public_group/validation.rs:615-629`, valn1001).
pub fn binding_extensions(payload: Vec<u8>) -> Vec<Extension> {
    vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(OWNER_BINDING_EXTENSION_TYPE)],
            &[],
            &[],
        )),
        Extension::Unknown(OWNER_BINDING_EXTENSION_TYPE, UnknownExtension(payload)),
    ]
}

/// A role-certificate leaf extension with an arbitrary payload.
pub fn role_cert_extension(payload: Vec<u8>) -> Extension {
    Extension::Unknown(ROLE_CERT_EXTENSION_TYPE, UnknownExtension(payload))
}

fn capabilities(extension_types: &[u16]) -> Capabilities {
    Capabilities::builder()
        .extensions(
            extension_types
                .iter()
                .map(|t| ExtensionType::from(*t))
                .collect(),
        )
        .build()
}

fn serialize(out: &MlsMessageOut) -> Vec<u8> {
    out.tls_serialize_detached().expect("serialize message")
}
