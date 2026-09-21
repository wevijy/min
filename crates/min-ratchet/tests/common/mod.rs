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
use min_ratchet::role_registry::{Registry, ROLE_REGISTRY_EXTENSION_TYPE};
use min_ratchet::BASELINE_CIPHERSUITE;
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialWithKey, Extension, ExtensionType, Extensions,
    GroupContext, KeyPackage, KeyPackageIn, LeafNodeIndex, LeafNodeParameters, MlsGroup,
    MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProcessedMessageContent,
    Proposal, ProtocolMessage, ProtocolVersion, RequiredCapabilitiesExtension, StagedWelcome,
    UnknownExtension,
};
use openmls::prelude::{NewSignerBundle, PreSharedKeyProposal};
use openmls::schedule::PreSharedKeyId;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize as _, Serialize as _};

/// Every extension type a leaf of an owned group advertises from C2 on. The
/// registry type is not optional: the GroupContext requires it, so a leaf
/// without it cannot join (valn0502, valn1415).
pub const M1_EXTENSION_TYPES: [u16; 3] = [
    OWNER_BINDING_EXTENSION_TYPE,
    ROLE_CERT_EXTENSION_TYPE,
    ROLE_REGISTRY_EXTENSION_TYPE,
];

/// A group participant driven through raw `openmls`.
pub struct RawMember {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    group: Option<MlsGroup>,
    /// Public half of the signer a dropped rotation would have installed.
    pending_key: Option<Vec<u8>>,
    /// One extra proposal the next commit carries by value.
    extra_proposal: Option<Proposal>,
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
            pending_key: None,
            extra_proposal: None,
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

    /// Creates an owned group with this participant as its binding owner —
    /// the shape `Session::create_owned_group` builds, but driven raw, so
    /// the owner himself can be a modified client.
    pub fn create_owned(&mut self, binding_payload: Vec<u8>) {
        let cfg = openmls::prelude::MlsGroupCreateConfig::builder()
            .ciphersuite(BASELINE_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .capabilities(capabilities(&M1_EXTENSION_TYPES))
            .with_group_context_extensions(
                Extensions::<GroupContext>::from_vec(owned_group_extensions(
                    binding_payload,
                    Registry::default().encode(),
                ))
                .expect("extensions"),
            )
            .build();
        self.group = Some(
            MlsGroup::new(
                &self.provider,
                &self.signer,
                &cfg,
                self.credential_with_key.clone(),
            )
            .expect("raw owned group"),
        );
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

    /// Leaf index of the leaf holding `signature_key`.
    pub fn index_of(&self, signature_key: &[u8]) -> LeafNodeIndex {
        self.group
            .as_ref()
            .expect("raw member is in a group")
            .members()
            .find(|m| m.signature_key == signature_key)
            .expect("key is in the tree")
            .index
    }

    /// Signature key of every leaf in the tree.
    pub fn leaf_keys(&self) -> Vec<Vec<u8>> {
        self.group
            .as_ref()
            .expect("raw member is in a group")
            .members()
            .map(|m| m.signature_key)
            .collect()
    }

    /// Epoch of the group this participant is in.
    pub fn epoch(&self) -> u64 {
        self.group
            .as_ref()
            .expect("raw member is in a group")
            .epoch()
            .as_u64()
    }

    /// One commit carrying whatever the caller asks for, built and then
    /// **dropped** locally: the attacker keeps his epoch, so several attempts
    /// can be built from one scene.
    pub fn commit(
        &mut self,
        removals: &[LeafNodeIndex],
        key_packages: &[Vec<u8>],
        gce: Option<Vec<Extension>>,
    ) -> Vec<u8> {
        self.commit_inner(removals, key_packages, gce, false)
    }

    /// The same commit, merged locally — for the arms where the attacker's
    /// commit is accepted and he has to stay in step.
    pub fn commit_and_merge(
        &mut self,
        removals: &[LeafNodeIndex],
        key_packages: &[Vec<u8>],
        gce: Option<Vec<Extension>>,
    ) -> Vec<u8> {
        self.commit_inner(removals, key_packages, gce, true)
    }

    /// A commit carrying one extra proposal by value — the way a modified
    /// client gets an off-list proposal past a receiver that queues nothing
    /// but a self-leave.
    pub fn commit_with_extra_proposal(&mut self, extra: Proposal) -> Vec<u8> {
        self.extra_proposal = Some(extra);
        let commit = self.commit_inner(&[], &[], None, false);
        self.extra_proposal = None;
        commit
    }

    fn commit_inner(
        &mut self,
        removals: &[LeafNodeIndex],
        key_packages: &[Vec<u8>],
        gce: Option<Vec<Extension>>,
        merge: bool,
    ) -> Vec<u8> {
        let adds: Vec<KeyPackage> = key_packages
            .iter()
            .map(|bytes| {
                KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
                    .expect("keypackage bytes")
                    .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                    .expect("keypackage validates")
            })
            .collect();
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self.group.as_mut().expect("raw member is in a group");
        let mut builder = group
            .commit_builder()
            .propose_removals(removals.iter().copied())
            .propose_adds(adds);
        if let Some(extra) = self.extra_proposal.clone() {
            builder = builder.add_proposal(extra);
        }
        if let Some(extensions) = gce {
            builder = builder
                .propose_group_context_extensions(
                    Extensions::<GroupContext>::from_vec(extensions).expect("extensions"),
                )
                .expect("raw commit: gce proposal");
        }
        let bundle = builder
            .load_psks(provider.storage())
            .expect("raw commit: load psks")
            .build(provider.rand(), provider.crypto(), signer, |_| true)
            .expect("raw commit: build")
            .stage_commit(provider)
            .expect("raw commit: stage");
        let commit = serialize(bundle.commit());
        if merge {
            group
                .merge_pending_commit(provider)
                .expect("raw commit: merge");
        } else {
            group
                .clear_pending_commit(provider.storage())
                .expect("raw commit: drop");
        }
        commit
    }

    /// Commit that rotates this participant's own leaf signature key, built
    /// and dropped locally.
    pub fn rotate_signature_key(&mut self, gce: Option<Vec<Extension>>) -> Vec<u8> {
        self.rotate_inner(gce, false)
    }

    /// The same rotation, merged locally: the participant signs with the new
    /// key from here on.
    pub fn rotate_and_merge(&mut self, gce: Option<Vec<Extension>>) -> Vec<u8> {
        self.rotate_inner(gce, true)
    }

    fn rotate_inner(&mut self, gce: Option<Vec<Extension>>, merge: bool) -> Vec<u8> {
        let fresh = SignatureKeyPair::new(SignatureScheme::ED25519).expect("fresh signer");
        let rebound = CredentialWithKey {
            credential: BasicCredential::new(fresh.to_public_vec()).into(),
            signature_key: fresh.to_public_vec().into(),
        };
        let bundle = NewSignerBundle {
            signer: &fresh,
            credential_with_key: rebound.clone(),
        };
        let provider = &self.provider;
        let old_signer = &self.signer;
        let group = self.group.as_mut().expect("raw member is in a group");
        let mut builder = group.commit_builder().force_self_update(true);
        if let Some(extensions) = gce {
            builder = builder
                .propose_group_context_extensions(
                    Extensions::<GroupContext>::from_vec(extensions).expect("extensions"),
                )
                .expect("raw rotation: gce proposal");
        }
        let staged = builder
            .load_psks(provider.storage())
            .expect("raw rotation: load psks")
            .build_with_new_signer(
                provider.rand(),
                provider.crypto(),
                old_signer,
                bundle,
                |_| true,
            )
            .expect("raw rotation: build")
            .stage_commit(provider)
            .expect("raw rotation: stage");
        let commit = serialize(staged.commit());
        if merge {
            group
                .merge_pending_commit(provider)
                .expect("raw rotation: merge");
            self.signer = fresh;
            self.credential_with_key = rebound;
        } else {
            group
                .clear_pending_commit(provider.storage())
                .expect("raw rotation: drop");
            self.pending_key = Some(fresh.to_public_vec());
        }
        commit
    }

    /// The signature key the last dropped rotation would have installed.
    pub fn pending_key(&self) -> Vec<u8> {
        self.pending_key.clone().expect("a rotation was built")
    }

    /// Standalone Remove proposal on this participant's own leaf.
    pub fn propose_self_leave(&mut self) -> Vec<u8> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self.group.as_mut().expect("raw member is in a group");
        let out = group
            .leave_group(provider, signer)
            .expect("raw self-leave proposal");
        serialize(&out)
    }

    /// An external PreSharedKey proposal over a PSK both sides already hold.
    ///
    /// Both sides is not decoration: openmls resolves a PSK proposal against
    /// the **receiver's** store as well, so a PSK only this client knows
    /// never reaches the rule that judges proposal types — it dies as "the
    /// PSK could not be found in the store".
    pub fn external_psk_proposal(&self, psk_id_bytes: &[u8], secret: &[u8]) -> Proposal {
        let psk_id = PreSharedKeyId::tls_deserialize_exact(psk_id_bytes).expect("psk id bytes");
        psk_id
            .store(&self.provider, secret)
            .expect("store the psk secret");
        Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk_id)))
    }

    /// Standalone Update proposal — a proposal type VS2 refuses.
    pub fn propose_update(&mut self) -> Vec<u8> {
        let provider = &self.provider;
        let signer = &self.signer;
        let group = self.group.as_mut().expect("raw member is in a group");
        let out = group
            .propose_self_update(provider, signer, LeafNodeParameters::default())
            .expect("raw update proposal")
            .0;
        serialize(&out)
    }

    /// Queues a proposal that arrived over the wire.
    pub fn store_proposal(&mut self, proposal_bytes: &[u8]) {
        let msg = MlsMessageIn::tls_deserialize_exact(proposal_bytes).expect("proposal bytes");
        let protocol: ProtocolMessage = match msg.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => panic!("expected a proposal message"),
        };
        let provider = &self.provider;
        let group = self.group.as_mut().expect("raw member is in a group");
        let processed = group
            .process_message(provider, protocol)
            .expect("raw member processes the proposal");
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group
                    .store_pending_proposal(provider.storage(), *proposal)
                    .expect("raw member stores the proposal");
            }
            _ => panic!("expected a proposal"),
        }
    }

    /// Applies a commit with openmls' own checks only.
    pub fn apply(&mut self, commit_bytes: &[u8]) {
        let msg = MlsMessageIn::tls_deserialize_exact(commit_bytes).expect("commit bytes");
        let protocol: ProtocolMessage = match msg.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => panic!("expected a commit message"),
        };
        let provider = &self.provider;
        let group = self.group.as_mut().expect("raw member is in a group");
        let processed = group
            .process_message(provider, protocol)
            .expect("raw member processes the commit");
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group
                    .merge_staged_commit(provider, *staged)
                    .expect("raw member merges the commit");
            }
            _ => panic!("expected a commit"),
        }
    }
}

/// The three GroupContext extensions of an owned group, with the payloads the
/// caller names — the honest shape, and the shape an attacker perturbs.
pub fn owned_group_extensions(
    binding_payload: Vec<u8>,
    registry_payload: Vec<u8>,
) -> Vec<Extension> {
    vec![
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
            UnknownExtension(binding_payload),
        ),
        Extension::Unknown(
            ROLE_REGISTRY_EXTENSION_TYPE,
            UnknownExtension(registry_payload),
        ),
    ]
}

/// The same three, with `registry` encoded.
pub fn extensions_with_registry(binding_payload: Vec<u8>, registry: &Registry) -> Vec<Extension> {
    owned_group_extensions(binding_payload, registry.encode())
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
