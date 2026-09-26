// SPDX-License-Identifier: Apache-2.0
//! `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK`, commit C1: arms K1–K3
//! of `plans/group-role-certs-v2.md` §11, plus K4 for the heir.
//!
//! - **K1** — the codec: a corpus of registries round-trips byte for byte,
//!   the layout is pinned by a golden and by field offsets, and every syntax
//!   violation is an error while everything that is *not* syntax survives
//!   decoding for `F` to judge.
//! - **K2** — `F` by table: each way an entry can fail, against the same
//!   entry in a form that holds.
//! - **K3** — `V` rule by rule, each denial against a positive control on the
//!   same scene.
//! - **K4** — the heir: the signature is checked inside `F`, the record
//!   grants nothing while the owner's leaf is there, activation makes the
//!   heir the root, and the state after activation converges — measured, not
//!   assumed.
//! - **K5** — the succession chain (TASK-136, design
//!   §13.3 OQ3): a chain of [`MAX_HEIR_CHAIN_DEPTH`] links is built through
//!   `V` one root at a time and read by a newcomer from the state alone; the
//!   ninth link is refused; a link not signed by the previous root is
//!   dropped by `F`; the links the chain needs survive the cleanup.
//!
//! Every arm here is a unit arm: no MLS, no network, no clock. That is the
//! point of C1 — `F` and `V` are pure functions, so their arms need no group.

use std::collections::BTreeSet;

use min_identity::{PrivateIdentity, ED25519_SIG_LEN};
use min_ratchet::owner_binding::{OwnerBinding, OWNER_BINDING_EXTENSION_TYPE};
use min_ratchet::role_registry::{
    cleanup, entry_len, roles, validate_commit, CommitFacts, Denial, Dest, EffectiveRole, Entry,
    EntryRole, GceFacts, GroupState, Registry, SigningKey, ENTRY_LEN, HEIR_ENTRY_LEN,
    MAX_CO_OWNERS, MAX_HEIR_CHAIN_DEPTH, MAX_ROLE_REGISTRY_ENTRIES, REGISTRY_HEADER_LEN,
    ROLE_BYTE_ADMIN, ROLE_BYTE_HEIR, ROLE_BYTE_OWNER, ROLE_REGISTRY_EXTENSION_TYPE,
    ROLE_REGISTRY_VERSION,
};
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The group id every arm signs and verifies against.
const GROUP_ID: &[u8] = b"min-role-registry-arms";

/// RFC 9420 `required_capabilities`. The payload is opaque to V1, which only
/// asks whether it changed.
const REQUIRED_CAPABILITIES_TYPE: u16 = 0x0003;
const REQUIRED_CAPABILITIES_PAYLOAD: [u8; 6] = [0x00, 0x04, 0xFF, 0x4D, 0xFF, 0x50];

const BOB: u8 = 0xB0;
const CAROL: u8 = 0xC0;
const DAVE: u8 = 0xD0;
const ERIN: u8 = 0xE0;
const FRANK: u8 = 0xF0;
const MALLORY: u8 = 0x30;

/// Epoch every scene sits in.
const EPOCH: u64 = 10;

fn key(tag: u8) -> SigningKey {
    [tag; 32]
}

fn dest(tag: u8) -> Dest {
    [tag; 24]
}

fn keyset(keys: &[SigningKey]) -> BTreeSet<SigningKey> {
    keys.iter().copied().collect()
}

/// The owner: a real Ed25519 identity, because the heir entry carries this
/// key's signature and `F` verifies it.
struct Scene {
    owner: PrivateIdentity,
    binding: OwnerBinding,
}

impl Scene {
    fn new() -> Self {
        let owner = PrivateIdentity::generate();
        let binding = OwnerBinding {
            sign_pub: owner.public().sign_pub_bytes(),
            owner_dest: dest(0xA1),
        };
        Self { owner, binding }
    }

    fn root(&self) -> SigningKey {
        self.binding.sign_pub
    }

    fn owner_dest(&self) -> Dest {
        self.binding.owner_dest
    }

    /// An heir entry signed by the owner for `group_id`.
    fn heir_entry_in(
        &self,
        group_id: &[u8],
        subject: SigningKey,
        subject_dest: Dest,
        since: u64,
    ) -> Entry {
        let unsigned = Entry::heir(
            subject,
            subject_dest,
            since,
            self.root(),
            [0u8; ED25519_SIG_LEN],
        );
        let signature = self.owner.sign(&unsigned.signed_message(group_id));
        Entry::heir(subject, subject_dest, since, self.root(), signature)
    }

    fn heir_entry(&self, subject: SigningKey, subject_dest: Dest, since: u64) -> Entry {
        self.heir_entry_in(GROUP_ID, subject, subject_dest, since)
    }

    fn state<'a>(
        &'a self,
        registry: &'a Registry,
        leaf_keys: &'a BTreeSet<SigningKey>,
        epoch: u64,
    ) -> GroupState<'a> {
        GroupState {
            group_id: GROUP_ID,
            binding: &self.binding,
            registry,
            leaf_keys,
            epoch,
        }
    }
}

fn extensions(binding: &OwnerBinding, registry: &Registry) -> Vec<(u16, Vec<u8>)> {
    vec![
        (OWNER_BINDING_EXTENSION_TYPE, binding.encode().to_vec()),
        (
            REQUIRED_CAPABILITIES_TYPE,
            REQUIRED_CAPABILITIES_PAYLOAD.to_vec(),
        ),
        (ROLE_REGISTRY_EXTENSION_TYPE, registry.encode()),
    ]
}

/// A commit that touches nothing: the baseline every arm varies one field of.
fn facts(committer: SigningKey, keys_post: &BTreeSet<SigningKey>) -> CommitFacts {
    CommitFacts {
        sender_is_member: true,
        proposals_on_allow_list: true,
        committer_key: committer,
        committer_key_changed: false,
        added: Vec::new(),
        removed: Vec::new(),
        self_removed: Vec::new(),
        new_leaf_extensions: Vec::new(),
        keys_post: keys_post.clone(),
        gce: None,
    }
}

/// Attaches a GroupContextExtensions proposal that installs `new`.
fn with_registry(facts: &mut CommitFacts, scene: &Scene, pre: &Registry, new: &Registry) {
    facts.gce = Some(GceFacts {
        extensions_pre: extensions(&scene.binding, pre),
        extensions_new: extensions(&scene.binding, new),
        proposed_by_committer: true,
    });
}

fn registry(entries: Vec<Entry>) -> Registry {
    Registry::new(entries).expect("registry")
}

fn without(registry: &Registry, dropped: &[SigningKey]) -> Registry {
    Registry::new(
        registry
            .entries()
            .iter()
            .filter(|e| !dropped.contains(&e.subject_key))
            .copied()
            .collect(),
    )
    .expect("registry")
}

fn plus(registry: &Registry, added: Vec<Entry>) -> Registry {
    let mut entries = registry.entries().to_vec();
    entries.extend(added);
    Registry::new(entries).expect("registry")
}

fn denial(pre: &GroupState<'_>, facts: &CommitFacts) -> Denial {
    validate_commit(pre, facts).expect_err("the commit should have been refused")
}

fn accepted(pre: &GroupState<'_>, facts: &CommitFacts) -> Registry {
    validate_commit(pre, facts).expect("the commit should have been accepted")
}

// ---------------------------------------------------------------- K1: codec

/// A structured corpus: every count from 0 to the ceiling, four role shapes,
/// three `since` values. Structured and not random on purpose — random bytes
/// prove a decoder rejects noise, not that it reads the format.
fn corpus(scene: &Scene) -> Vec<Registry> {
    let mut out = Vec::new();
    for count in 0..=MAX_ROLE_REGISTRY_ENTRIES {
        for shape in 0..4u8 {
            let mut entries = Vec::new();
            for index in 0..count {
                let tag = 0x10 + u8::try_from(index).expect("tag");
                let since = match index % 3 {
                    0 => 0,
                    1 => 1,
                    _ => u64::MAX,
                };
                let entry = match shape {
                    0 => Entry::co_owner(key(tag), dest(tag), since, scene.root()),
                    1 => Entry::admin(key(tag), dest(tag), since, scene.root()),
                    2 if index % 2 == 0 => {
                        Entry::co_owner(key(tag), dest(tag), since, scene.root())
                    }
                    2 => Entry::admin(key(tag), dest(tag), since, scene.root()),
                    _ if index == 0 => scene.heir_entry(key(tag), dest(tag), since),
                    _ => Entry::admin(key(tag), dest(tag), since, scene.root()),
                };
                entries.push(entry);
            }
            out.push(registry(entries));
        }
    }
    out
}

#[test]
fn k1_the_corpus_round_trips_byte_for_byte() {
    let scene = Scene::new();
    let corpus = corpus(&scene);
    let mut entries_seen = 0usize;
    for original in &corpus {
        let bytes = original.encode();
        assert_eq!(bytes.len(), original.encoded_len(), "encoded_len disagrees");
        let decoded = Registry::decode(&bytes).expect("canonical registry decodes");
        assert_eq!(&decoded, original, "decode ∘ encode is not the identity");
        assert_eq!(decoded.encode(), bytes, "re-encoding changed the bytes");
        entries_seen += original.entries().len();
    }
    assert_eq!(corpus.len(), 68, "corpus size");
    assert_eq!(entries_seen, 544, "entries walked");
}

/// A registry with every byte fixed: no generated key anywhere, so the
/// encoding is the same on every machine and can be pinned.
fn golden_registry() -> Registry {
    registry(vec![
        Entry::co_owner(key(BOB), dest(BOB), 1, key(0xA1)),
        Entry::admin(key(CAROL), dest(CAROL), 2, key(BOB)),
        Entry::heir(
            key(DAVE),
            dest(DAVE),
            0x0102_0304_0506_0708,
            key(0xA1),
            [0x5A; ED25519_SIG_LEN],
        ),
    ])
}

#[test]
fn k1_the_layout_is_pinned_by_a_golden() {
    let plain = registry(vec![
        Entry::co_owner(key(BOB), dest(BOB), 1, key(0xA1)),
        Entry::admin(key(CAROL), dest(CAROL), 2, key(BOB)),
        Entry::admin(key(DAVE), dest(DAVE), 0x0102_0304_0506_0708, key(0xA1)),
    ]);
    let bytes = plain.encode();
    assert_eq!(bytes.len(), REGISTRY_HEADER_LEN + 3 * ENTRY_LEN);
    assert_eq!(bytes.len(), 293, "design §4.2: 2 + 3 × 97");

    // The pinned bytes. A hash rather than 357 hex characters: the corpus arm
    // proves the round trip and the offsets arm proves the field positions,
    // so what is left for the golden is "these exact bytes, still".
    let golden = golden_registry().encode();
    assert_eq!(
        golden.len(),
        REGISTRY_HEADER_LEN + 2 * ENTRY_LEN + HEIR_ENTRY_LEN
    );
    assert_eq!(golden.len(), 357, "2 + 97 + 97 + 161");
    let digest = Sha256::digest(&golden);
    assert_eq!(
        hex(&digest),
        "28a3521dbb40fd659eecb88abbea2355024f629ef2b8b8dbf2568d388f1ea6c3",
        "the encoding of the golden registry changed"
    );

    assert_eq!(entry_len(ROLE_BYTE_HEIR), 161);
    assert_eq!(entry_len(ROLE_BYTE_OWNER), 97);
    assert_eq!(entry_len(ROLE_BYTE_ADMIN), 97);
    assert_eq!(entry_len(0xFF), 97, "an unknown role stays walkable");
}

#[test]
fn k1_the_field_offsets_hold_across_the_corpus() {
    let scene = Scene::new();
    let mut fields_checked = 0usize;
    for reg in corpus(&scene).iter().chain([golden_registry()].iter()) {
        let bytes = reg.encode();
        assert_eq!(bytes[0], ROLE_REGISTRY_VERSION, "version");
        assert_eq!(usize::from(bytes[1]), reg.entries().len(), "count");
        let mut at = REGISTRY_HEADER_LEN;
        for entry in reg.entries() {
            assert_eq!(&bytes[at..at + 32], &entry.subject_key, "subject_key");
            assert_eq!(
                &bytes[at + 32..at + 56],
                &entry.subject_dest,
                "subject_dest"
            );
            assert_eq!(bytes[at + 56], entry.role, "role");
            assert_eq!(
                &bytes[at + 57..at + 65],
                &entry.since.to_be_bytes(),
                "since"
            );
            assert_eq!(&bytes[at + 65..at + 97], &entry.issuer_key, "issuer_key");
            if let Some(signature) = entry.signature {
                assert_eq!(entry.role, ROLE_BYTE_HEIR, "only the heir signs");
                assert_eq!(&bytes[at + 97..at + 161], &signature, "signature");
            }
            at += entry.encoded_len();
            fields_checked += 5;
        }
        assert_eq!(at, bytes.len(), "the entries fill the payload exactly");
    }
    assert_eq!(fields_checked, 2735, "fields walked");
}

#[test]
fn k1_every_syntax_violation_is_an_error() {
    let scene = Scene::new();
    let mut checked = 0usize;
    for original in corpus(&scene).iter().filter(|r| !r.entries().is_empty()) {
        let bytes = original.encode();

        let mut short = bytes.clone();
        short.pop();
        assert!(Registry::decode(&short).is_err(), "one byte short decoded");

        let mut long = bytes.clone();
        long.push(0);
        assert!(Registry::decode(&long).is_err(), "one byte long decoded");

        let mut wrong_version = bytes.clone();
        wrong_version[0] = ROLE_REGISTRY_VERSION + 1;
        assert!(Registry::decode(&wrong_version).is_err(), "version ignored");

        let mut wrong_count = bytes.clone();
        wrong_count[1] = wrong_count[1].wrapping_add(1);
        assert!(Registry::decode(&wrong_count).is_err(), "count ignored");

        if original.entries().len() >= 2 {
            // Descending order, built by swapping the first two subject keys.
            let mut unsorted = bytes.clone();
            let first = REGISTRY_HEADER_LEN;
            let second = first + original.entries()[0].encoded_len();
            let a = unsorted[first..first + 32].to_vec();
            let b = unsorted[second..second + 32].to_vec();
            unsorted[first..first + 32].copy_from_slice(&b);
            unsorted[second..second + 32].copy_from_slice(&a);
            assert!(Registry::decode(&unsorted).is_err(), "order ignored");

            let mut duplicate = bytes.clone();
            duplicate[second..second + 32].copy_from_slice(&a);
            assert!(Registry::decode(&duplicate).is_err(), "duplicate accepted");
        }
        checked += 1;
    }
    assert_eq!(checked, 64, "non-empty corpus members checked");

    assert!(Registry::decode(&[]).is_err(), "empty payload");
    assert!(
        Registry::decode(&[ROLE_REGISTRY_VERSION]).is_err(),
        "header"
    );
    assert_eq!(
        Registry::decode(&[ROLE_REGISTRY_VERSION, 0]).expect("empty registry"),
        Registry::default()
    );
}

#[test]
fn k1_a_malformed_payload_is_empty_for_f_and_a_denial_for_v() {
    let scene = Scene::new();
    let junk = [ROLE_REGISTRY_VERSION, 3, 0x00];
    assert_eq!(Registry::decode_or_empty(Some(&junk)), Registry::default());
    assert_eq!(Registry::decode_or_empty(None), Registry::default());

    let pre = registry(vec![Entry::co_owner(key(BOB), dest(BOB), 1, scene.root())]);
    let keys = keyset(&[scene.root(), key(BOB)]);
    let state = scene.state(&pre, &keys, EPOCH);
    let mut commit = facts(scene.root(), &keys);
    commit.gce = Some(GceFacts {
        extensions_pre: extensions(&scene.binding, &pre),
        extensions_new: vec![
            (
                OWNER_BINDING_EXTENSION_TYPE,
                scene.binding.encode().to_vec(),
            ),
            (
                REQUIRED_CAPABILITIES_TYPE,
                REQUIRED_CAPABILITIES_PAYLOAD.to_vec(),
            ),
            (ROLE_REGISTRY_EXTENSION_TYPE, junk.to_vec()),
        ],
        proposed_by_committer: true,
    });
    assert!(matches!(denial(&state, &commit), Denial::RegistrySyntax(_)));
}

#[test]
fn k1_syntax_survives_everything_that_is_not_syntax() {
    // Design §4.2 (S4): over the ceiling, three co-owners, an unknown role,
    // a repeated dest, the root as a subject and the owner's dest as a
    // subject dest — the payload is still a payload, and `F` drops exactly
    // the entries that fail it.
    let scene = Scene::new();
    let mut entries = vec![
        Entry::co_owner(key(0x01), dest(0x01), 1, scene.root()),
        Entry::co_owner(key(0x02), dest(0x02), 1, scene.root()),
        Entry::co_owner(key(0x03), dest(0x03), 1, scene.root()),
        Entry {
            role: 0x7F,
            ..Entry::admin(key(0x04), dest(0x04), 1, scene.root())
        },
        Entry::admin(key(0x05), dest(0x09), 1, scene.root()),
        Entry::admin(key(0x06), dest(0x09), 1, scene.root()),
        Entry::admin(scene.root(), dest(0x07), 1, scene.root()),
        Entry::admin(key(0x08), scene.owner_dest(), 1, scene.root()),
    ];
    for index in 0..9u8 {
        entries.push(Entry::admin(
            key(0x60 + index),
            dest(0x60 + index),
            1,
            scene.root(),
        ));
    }
    assert_eq!(entries.len(), 17, "over MAX_ROLE_REGISTRY_ENTRIES");
    let reg = registry(entries);
    let bytes = reg.encode();
    assert_eq!(
        Registry::decode(&bytes).expect("17 entries are still syntax"),
        reg
    );

    let mut leaves: Vec<SigningKey> = reg.entries().iter().map(|e| e.subject_key).collect();
    leaves.push(scene.root());
    let keys = keyset(&leaves);
    let state = scene.state(&reg, &keys, EPOCH);
    let view = roles(&state);

    assert_eq!(view.co_owners().len(), 3, "F does not know the ceiling");
    assert_eq!(view.role_of_key(&key(0x04)), EffectiveRole::Member, "role");
    assert_eq!(view.role_of_key(&key(0x05)), EffectiveRole::Member, "dup");
    assert_eq!(view.role_of_key(&key(0x06)), EffectiveRole::Member, "dup");
    assert_eq!(
        view.role_of_key(&scene.root()),
        EffectiveRole::Owner,
        "the root is the root, and his entry gives nothing"
    );
    assert!(
        !view.is_effective(
            &reg.entries()
                .iter()
                .find(|e| e.subject_key == scene.root())
                .copied()
                .expect("entry")
        ),
        "an entry naming the root is dropped"
    );
    assert_eq!(view.role_of_key(&key(0x08)), EffectiveRole::Member, "dest");
    assert_eq!(
        view.admins().len(),
        9,
        "the nine sound admins are untouched"
    );
}

// -------------------------------------------------------------------- K2: F

/// Bob and Carol are co-owners of the owner, Dave is Bob's admin, Erin is the
/// owner's admin, Frank is a plain member.
fn k2_registry(scene: &Scene) -> Registry {
    registry(vec![
        Entry::co_owner(key(BOB), dest(BOB), 1, scene.root()),
        Entry::co_owner(key(CAROL), dest(CAROL), 1, scene.root()),
        Entry::admin(key(DAVE), dest(DAVE), 2, key(BOB)),
        Entry::admin(key(ERIN), dest(ERIN), 2, scene.root()),
    ])
}

fn k2_keys(scene: &Scene) -> BTreeSet<SigningKey> {
    keyset(&[
        scene.root(),
        key(BOB),
        key(CAROL),
        key(DAVE),
        key(ERIN),
        key(FRANK),
    ])
}

#[test]
fn k2_the_sound_registry_gives_the_roles_it_names() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = scene.state(&reg, &keys, EPOCH);
    let view = roles(&state);

    assert_eq!(view.root(), Some(scene.root()));
    assert_eq!(view.role_of_key(&scene.root()), EffectiveRole::Owner);
    assert_eq!(view.role_of_key(&key(BOB)), EffectiveRole::Owner);
    assert_eq!(view.role_of_key(&key(CAROL)), EffectiveRole::Owner);
    assert_eq!(view.role_of_key(&key(DAVE)), EffectiveRole::Admin);
    assert_eq!(view.role_of_key(&key(ERIN)), EffectiveRole::Admin);
    assert_eq!(view.role_of_key(&key(FRANK)), EffectiveRole::Member);

    assert_eq!(view.role_of_dest(&scene.owner_dest()), EffectiveRole::Owner);
    assert_eq!(view.role_of_dest(&dest(BOB)), EffectiveRole::Owner);
    assert_eq!(view.role_of_dest(&dest(DAVE)), EffectiveRole::Admin);
    assert_eq!(view.role_of_dest(&dest(FRANK)), EffectiveRole::Member);

    assert_eq!(view.dest_of_key(&scene.root()), Some(scene.owner_dest()));
    assert_eq!(view.dest_of_key(&key(BOB)), Some(dest(BOB)));
    assert_eq!(view.dest_of_key(&key(FRANK)), None);
}

#[test]
fn k2_an_entry_that_fails_gives_nothing_and_takes_nothing_with_it() {
    let scene = Scene::new();
    let sound = k2_registry(&scene);
    let keys = k2_keys(&scene);

    // Each case: what is wrong with Dave's entry, and what Dave gets.
    let cases: Vec<(&str, Entry, EffectiveRole)> = vec![
        (
            "sound: admin of the co-owner Bob",
            Entry::admin(key(DAVE), dest(DAVE), 2, key(BOB)),
            EffectiveRole::Admin,
        ),
        (
            "issuer is an admin, not a co-owner",
            Entry::admin(key(DAVE), dest(DAVE), 3, key(ERIN)),
            EffectiveRole::Member,
        ),
        (
            "issuer is nobody",
            Entry::admin(key(DAVE), dest(DAVE), 2, key(MALLORY)),
            EffectiveRole::Member,
        ),
        (
            "delegation is older than the issuer's own appointment",
            Entry::admin(key(DAVE), dest(DAVE), 1, key(BOB)),
            EffectiveRole::Member,
        ),
        (
            "since equals the current epoch",
            Entry::admin(key(DAVE), dest(DAVE), EPOCH, key(BOB)),
            EffectiveRole::Member,
        ),
        (
            "since is in the future",
            Entry::admin(key(DAVE), dest(DAVE), EPOCH + 1, key(BOB)),
            EffectiveRole::Member,
        ),
        (
            "the subject has no leaf",
            Entry::admin(key(MALLORY), dest(DAVE), 2, key(BOB)),
            EffectiveRole::Member,
        ),
        (
            "the subject dest is the owner's",
            Entry::admin(key(DAVE), scene.owner_dest(), 2, key(BOB)),
            EffectiveRole::Member,
        ),
        (
            "the role byte is one this build does not know",
            Entry {
                role: 0x7F,
                ..Entry::admin(key(DAVE), dest(DAVE), 2, key(BOB))
            },
            EffectiveRole::Member,
        ),
        (
            "an Owner entry issued by someone who is not the root",
            Entry::co_owner(key(DAVE), dest(DAVE), 2, key(BOB)),
            EffectiveRole::Member,
        ),
        (
            "sound: an Owner entry issued by the root",
            Entry::co_owner(key(DAVE), dest(DAVE), 2, scene.root()),
            EffectiveRole::Owner,
        ),
    ];

    let mut checked = 0usize;
    for (name, dave, expected) in &cases {
        let reg = plus(&without(&sound, &[key(DAVE)]), vec![*dave]);
        let state = scene.state(&reg, &keys, EPOCH);
        let view = roles(&state);
        assert_eq!(
            view.role_of_key(&dave.subject_key),
            *expected,
            "case: {name}"
        );
        if *expected == EffectiveRole::Member {
            assert_eq!(view.dest_of_key(&dave.subject_key), None, "case: {name}");
        }
        // Whatever is wrong with Dave, the rest of the registry stands.
        assert_eq!(view.role_of_key(&key(BOB)), EffectiveRole::Owner, "{name}");
        assert_eq!(view.role_of_key(&key(ERIN)), EffectiveRole::Admin, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 11, "F cases walked");
}

#[test]
fn k2_a_repeated_dest_takes_down_both_entries_and_only_them() {
    let scene = Scene::new();
    let reg = registry(vec![
        Entry::co_owner(key(BOB), dest(BOB), 1, scene.root()),
        Entry::admin(key(DAVE), dest(ERIN), 2, key(BOB)),
        Entry::admin(key(ERIN), dest(ERIN), 2, scene.root()),
    ]);
    let keys = k2_keys(&scene);
    let state = scene.state(&reg, &keys, EPOCH);
    let view = roles(&state);
    assert_eq!(view.role_of_key(&key(DAVE)), EffectiveRole::Member);
    assert_eq!(view.role_of_key(&key(ERIN)), EffectiveRole::Member);
    assert_eq!(view.role_of_key(&key(BOB)), EffectiveRole::Owner);
    assert_eq!(view.role_of_dest(&dest(ERIN)), EffectiveRole::Member);
}

#[test]
fn k2_dropping_the_issuer_drops_the_delegation_with_no_commit_at_all() {
    // Design §6.6 case 1: a co-owner's admins stop being admins by
    // themselves. The discriminator is the leaf set, nothing else.
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let with_bob = k2_keys(&scene);
    let without_bob = keyset(&[scene.root(), key(CAROL), key(DAVE), key(ERIN), key(FRANK)]);

    let state = scene.state(&reg, &with_bob, EPOCH);
    assert_eq!(roles(&state).role_of_key(&key(DAVE)), EffectiveRole::Admin);

    let state = scene.state(&reg, &without_bob, EPOCH);
    let view = roles(&state);
    assert_eq!(view.role_of_key(&key(BOB)), EffectiveRole::Member);
    assert_eq!(view.role_of_key(&key(DAVE)), EffectiveRole::Member);
    assert_eq!(view.role_of_key(&key(ERIN)), EffectiveRole::Admin);
}

// -------------------------------------------------------------------- K3: V

fn k3_state<'a>(
    scene: &'a Scene,
    reg: &'a Registry,
    keys: &'a BTreeSet<SigningKey>,
) -> GroupState<'a> {
    scene.state(reg, keys, EPOCH)
}

#[test]
fn k3_vs1_an_external_commit_is_refused() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let mut commit = facts(key(BOB), &keys);
    assert!(validate_commit(&state, &commit).is_ok(), "control");
    commit.sender_is_member = false;
    assert_eq!(denial(&state, &commit), Denial::SenderNotMember);
}

#[test]
fn k3_vs2_a_proposal_outside_the_allow_list_is_refused() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let mut commit = facts(key(BOB), &keys);
    assert!(validate_commit(&state, &commit).is_ok(), "control");
    commit.proposals_on_allow_list = false;
    assert_eq!(denial(&state, &commit), Denial::ProposalNotAllowed);
}

#[test]
fn k3_v0_a_new_leaf_may_carry_no_extension_at_all() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let mut commit = facts(key(BOB), &keys);
    commit.added = vec![key(MALLORY)];
    commit.keys_post.insert(key(MALLORY));
    assert!(validate_commit(&state, &commit).is_ok(), "control");
    commit.new_leaf_extensions = vec![0xFF4E];
    assert_eq!(denial(&state, &commit), Denial::LeafExtension(0xFF4E));
}

#[test]
fn k3_v1_the_group_context_changes_only_in_the_registry() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);
    let new = without(&reg, &[key(ERIN)]);

    let mut control = facts(scene.root(), &keys);
    with_registry(&mut control, &scene, &reg, &new);
    assert!(validate_commit(&state, &control).is_ok(), "control");

    let other_binding = OwnerBinding {
        sign_pub: key(MALLORY),
        owner_dest: dest(MALLORY),
    };
    let mut rewritten = control.clone();
    if let Some(gce) = rewritten.gce.as_mut() {
        gce.extensions_new = extensions(&other_binding, &new);
    }
    assert_eq!(denial(&state, &rewritten), Denial::GroupContextChanged);

    let mut capabilities = control.clone();
    if let Some(gce) = capabilities.gce.as_mut() {
        gce.extensions_new[1].1.push(0xFF);
    }
    assert_eq!(denial(&state, &capabilities), Denial::GroupContextChanged);

    let mut added = control.clone();
    if let Some(gce) = added.gce.as_mut() {
        gce.extensions_new.push((0xFF4E, vec![1, 2, 3]));
    }
    assert_eq!(denial(&state, &added), Denial::GroupContextChanged);

    let mut dropped = control.clone();
    if let Some(gce) = dropped.gce.as_mut() {
        gce.extensions_new.remove(0);
    }
    assert_eq!(denial(&state, &dropped), Denial::GroupContextChanged);

    let mut foreign = control.clone();
    if let Some(gce) = foreign.gce.as_mut() {
        gce.proposed_by_committer = false;
    }
    assert_eq!(denial(&state, &foreign), Denial::GceNotFromCommitter);
}

#[test]
fn k3_v4_a_role_holder_cannot_be_taken_out_without_the_cleanup() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let mut commit = facts(scene.root(), &keys);
    commit.removed = vec![key(ERIN)];
    commit.keys_post.remove(&key(ERIN));
    assert_eq!(denial(&state, &commit), Denial::RegistryNotCleaned);

    let cleaned = without(&reg, &[key(ERIN)]);
    assert_eq!(cleanup(&reg, &commit.keys_post), cleaned, "V3");
    with_registry(&mut commit, &scene, &reg, &cleaned);
    assert_eq!(accepted(&state, &commit), cleaned);

    // A commit that touches no role holder needs no GCE at all.
    let mut plain = facts(key(BOB), &keys);
    plain.removed = vec![key(FRANK)];
    plain.keys_post.remove(&key(FRANK));
    assert_eq!(accepted(&state, &plain), reg);
}

#[test]
fn k3_v3_dropping_a_co_owner_cascades_to_the_admins_he_issued() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let mut left = keys.clone();
    left.remove(&key(BOB));
    let cascaded = without(&reg, &[key(BOB), key(DAVE)]);
    assert_eq!(cleanup(&reg, &left), cascaded, "Bob's admin goes with him");

    let mut commit = facts(scene.root(), &keys);
    commit.removed = vec![key(BOB)];
    commit.keys_post.remove(&key(BOB));
    with_registry(&mut commit, &scene, &reg, &cascaded);
    assert_eq!(accepted(&state, &commit), cascaded);

    // Keeping Dave in the registry is not the cleanup, and V says so.
    let half = without(&reg, &[key(BOB)]);
    let mut half_commit = facts(scene.root(), &keys);
    half_commit.removed = vec![key(BOB)];
    half_commit.keys_post.remove(&key(BOB));
    with_registry(&mut half_commit, &scene, &reg, &half);
    assert_eq!(denial(&state, &half_commit), Denial::EntryNotFresh);
}

#[test]
fn k3_v5_only_the_root_demotes_a_co_owner_and_anyone_may_resign() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);
    let without_carol = without(&reg, &[key(CAROL)]);

    let mut by_root = facts(scene.root(), &keys);
    with_registry(&mut by_root, &scene, &reg, &without_carol);
    assert_eq!(accepted(&state, &by_root), without_carol);

    let mut by_co_owner = facts(key(BOB), &keys);
    with_registry(&mut by_co_owner, &scene, &reg, &without_carol);
    assert_eq!(denial(&state, &by_co_owner), Denial::UnauthorizedRemoval);

    let mut by_herself = facts(key(CAROL), &keys);
    with_registry(&mut by_herself, &scene, &reg, &without_carol);
    assert_eq!(accepted(&state, &by_herself), without_carol, "resignation");

    // Bob resigns, and his own admin has to go with him.
    let bob_resigns = without(&reg, &[key(BOB), key(DAVE)]);
    let mut resign = facts(key(BOB), &keys);
    with_registry(&mut resign, &scene, &reg, &bob_resigns);
    assert_eq!(accepted(&state, &resign), bob_resigns);

    let half = without(&reg, &[key(BOB)]);
    let mut half_resign = facts(key(BOB), &keys);
    with_registry(&mut half_resign, &scene, &reg, &half);
    assert_eq!(denial(&state, &half_resign), Denial::CascadeIncomplete);

    // An admin resigns on his own.
    let dave_resigns = without(&reg, &[key(DAVE)]);
    let mut admin_resign = facts(key(DAVE), &keys);
    with_registry(&mut admin_resign, &scene, &reg, &dave_resigns);
    assert_eq!(accepted(&state, &admin_resign), dave_resigns);
}

#[test]
fn k3_v5_a_co_owner_drops_his_own_admin_and_the_owners_but_not_a_foreign_one() {
    // Decision 9 / R11: Carol may not drop Dave, who is Bob's.
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let without_dave = without(&reg, &[key(DAVE)]);
    let mut foreign = facts(key(CAROL), &keys);
    with_registry(&mut foreign, &scene, &reg, &without_dave);
    assert_eq!(denial(&state, &foreign), Denial::UnauthorizedRemoval);

    let mut own = facts(key(BOB), &keys);
    with_registry(&mut own, &scene, &reg, &without_dave);
    assert_eq!(accepted(&state, &own), without_dave, "his own admin");

    let without_erin = without(&reg, &[key(ERIN)]);
    let mut owners_admin = facts(key(CAROL), &keys);
    with_registry(&mut owners_admin, &scene, &reg, &without_erin);
    assert_eq!(
        accepted(&state, &owners_admin),
        without_erin,
        "the owner's admin is fair game for a co-owner"
    );

    let mut by_member = facts(key(FRANK), &keys);
    with_registry(&mut by_member, &scene, &reg, &without_erin);
    assert_eq!(denial(&state, &by_member), Denial::UnauthorizedRemoval);
}

#[test]
fn k3_v5_an_addition_names_this_commit_as_its_origin() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let fresh = Entry::admin(key(FRANK), dest(FRANK), EPOCH, scene.root());
    let new = plus(&reg, vec![fresh]);
    let mut control = facts(scene.root(), &keys);
    with_registry(&mut control, &scene, &reg, &new);
    assert_eq!(accepted(&state, &control), new);

    for (name, entry, expected) in [
        (
            "since is not this epoch",
            Entry::admin(key(FRANK), dest(FRANK), EPOCH - 1, scene.root()),
            Denial::EntryNotFresh,
        ),
        (
            "the issuer is someone else",
            Entry::admin(key(FRANK), dest(FRANK), EPOCH, key(BOB)),
            Denial::EntryNotFresh,
        ),
        (
            "the subject has no leaf",
            Entry::admin(key(MALLORY), dest(MALLORY), EPOCH, scene.root()),
            Denial::EntryNotEffective,
        ),
        (
            "a co-owner slot the root did not free",
            Entry::co_owner(key(FRANK), dest(FRANK), EPOCH, scene.root()),
            Denial::TooManyCoOwners,
        ),
    ] {
        let new = plus(&reg, vec![entry]);
        let mut commit = facts(scene.root(), &keys);
        with_registry(&mut commit, &scene, &reg, &new);
        assert_eq!(denial(&state, &commit), expected, "case: {name}");
    }

    // Freeing a slot in the same commit is the way to appoint a third.
    let swapped = plus(
        &without(&reg, &[key(CAROL)]),
        vec![Entry::co_owner(
            key(FRANK),
            dest(FRANK),
            EPOCH,
            scene.root(),
        )],
    );
    let mut swap = facts(scene.root(), &keys);
    with_registry(&mut swap, &scene, &reg, &swapped);
    assert_eq!(accepted(&state, &swap), swapped);
}

#[test]
fn k3_v5_who_may_appoint_whom() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    // A co-owner appoints an admin (decision 7).
    let by_co_owner = plus(
        &reg,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, key(BOB))],
    );
    let mut commit = facts(key(BOB), &keys);
    with_registry(&mut commit, &scene, &reg, &by_co_owner);
    assert_eq!(accepted(&state, &commit), by_co_owner);

    // An admin does not.
    let by_admin = plus(
        &reg,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, key(ERIN))],
    );
    let mut commit = facts(key(ERIN), &keys);
    with_registry(&mut commit, &scene, &reg, &by_admin);
    assert_eq!(denial(&state, &commit), Denial::UnauthorizedAddition);

    // Nor does a plain member.
    let by_member = plus(
        &reg,
        vec![Entry::admin(key(MALLORY), dest(MALLORY), EPOCH, key(FRANK))],
    );
    let mut commit = facts(key(FRANK), &keys);
    commit.added = vec![key(MALLORY)];
    commit.keys_post.insert(key(MALLORY));
    with_registry(&mut commit, &scene, &reg, &by_member);
    assert_eq!(denial(&state, &commit), Denial::UnauthorizedAddition);

    // A co-owner does not mint another co-owner, even with a slot free.
    let one_co_owner = registry(vec![
        Entry::co_owner(key(BOB), dest(BOB), 1, scene.root()),
        Entry::admin(key(ERIN), dest(ERIN), 2, scene.root()),
    ]);
    let state = k3_state(&scene, &one_co_owner, &keys);
    let second_tier = plus(
        &one_co_owner,
        vec![Entry::co_owner(key(FRANK), dest(FRANK), EPOCH, key(BOB))],
    );
    let mut commit = facts(key(BOB), &keys);
    with_registry(&mut commit, &scene, &one_co_owner, &second_tier);
    assert_eq!(denial(&state, &commit), Denial::UnauthorizedAddition);

    // The root, on the same scene, may.
    let by_root = plus(
        &one_co_owner,
        vec![Entry::co_owner(
            key(FRANK),
            dest(FRANK),
            EPOCH,
            scene.root(),
        )],
    );
    let mut commit = facts(scene.root(), &keys);
    with_registry(&mut commit, &scene, &one_co_owner, &by_root);
    assert_eq!(accepted(&state, &commit), by_root);
}

#[test]
fn k3_v5_the_registry_ceiling_holds_on_additions_only() {
    let scene = Scene::new();
    let mut entries = vec![
        Entry::co_owner(key(BOB), dest(BOB), 1, scene.root()),
        Entry::co_owner(key(CAROL), dest(CAROL), 1, scene.root()),
    ];
    let mut leaves = vec![scene.root(), key(BOB), key(CAROL)];
    for index in 0..14u8 {
        let tag = 0x20 + index;
        entries.push(Entry::admin(key(tag), dest(tag), 2, scene.root()));
        leaves.push(key(tag));
    }
    let reg = registry(entries);
    assert_eq!(reg.entries().len(), MAX_ROLE_REGISTRY_ENTRIES);
    leaves.push(key(FRANK));
    let keys = keyset(&leaves);
    let state = k3_state(&scene, &reg, &keys);

    let over = plus(
        &reg,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, scene.root())],
    );
    let mut commit = facts(scene.root(), &keys);
    with_registry(&mut commit, &scene, &reg, &over);
    assert_eq!(denial(&state, &commit), Denial::TooManyEntries);

    // The same addition after a removal fits.
    let swapped = plus(
        &without(&reg, &[key(0x20)]),
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, scene.root())],
    );
    let mut swap = facts(scene.root(), &keys);
    with_registry(&mut swap, &scene, &reg, &swapped);
    assert_eq!(accepted(&state, &swap), swapped);
}

#[test]
fn k3_v6a_a_key_this_commit_removes_may_not_be_added_back_by_it() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);
    let cleaned = without(&reg, &[key(DAVE)]);

    let mut both = facts(scene.root(), &keys);
    both.removed = vec![key(DAVE)];
    both.added = vec![key(DAVE)];
    with_registry(&mut both, &scene, &reg, &cleaned);
    assert_eq!(denial(&state, &both), Denial::ReAddedRemovedKey);

    // Removing one key and adding another is ordinary business.
    let mut different = facts(scene.root(), &keys);
    different.removed = vec![key(DAVE)];
    different.added = vec![key(MALLORY)];
    different.keys_post.remove(&key(DAVE));
    different.keys_post.insert(key(MALLORY));
    with_registry(&mut different, &scene, &reg, &cleaned);
    assert_eq!(accepted(&state, &different), cleaned);
}

#[test]
fn k3_v6a_covers_the_fourth_form_a_voluntary_exit_plus_an_add() {
    // Design §5.2, MF-2: Dave leaves by his own proposal and Bob commits the
    // exit together with an Add of Dave's own KeyPackage. `removed_others()`
    // would not see it; `removed` does.
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);
    let cleaned = without(&reg, &[key(DAVE)]);

    let mut smuggled = facts(key(BOB), &keys);
    smuggled.removed = vec![key(DAVE)];
    smuggled.self_removed = vec![key(DAVE)];
    smuggled.added = vec![key(DAVE)];
    with_registry(&mut smuggled, &scene, &reg, &cleaned);
    assert_eq!(denial(&state, &smuggled), Denial::ReAddedRemovedKey);

    let mut honest = facts(key(BOB), &keys);
    honest.removed = vec![key(DAVE)];
    honest.self_removed = vec![key(DAVE)];
    honest.added = vec![key(MALLORY)];
    honest.keys_post.remove(&key(DAVE));
    honest.keys_post.insert(key(MALLORY));
    with_registry(&mut honest, &scene, &reg, &cleaned);
    assert_eq!(accepted(&state, &honest), cleaned, "the cleanup happened");
}

#[test]
fn k3_v7a_nobody_takes_the_owners_leaf_out_but_the_owner() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let mut kick = facts(key(BOB), &keys);
    kick.removed = vec![scene.root()];
    kick.keys_post.remove(&scene.root());
    assert_eq!(denial(&state, &kick), Denial::OwnerLeafRemoved);

    let mut exit = facts(key(BOB), &keys);
    exit.removed = vec![scene.root()];
    exit.self_removed = vec![scene.root()];
    exit.keys_post.remove(&scene.root());
    assert_eq!(accepted(&state, &exit), reg, "his own exit is his own");
}

#[test]
fn k3_v7b_only_the_root_removes_a_co_owner() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);
    let cleaned = without(&reg, &[key(CAROL)]);

    let mut by_co_owner = facts(key(BOB), &keys);
    by_co_owner.removed = vec![key(CAROL)];
    by_co_owner.keys_post.remove(&key(CAROL));
    with_registry(&mut by_co_owner, &scene, &reg, &cleaned);
    assert_eq!(denial(&state, &by_co_owner), Denial::CoOwnerRemoval);

    let mut by_root = facts(scene.root(), &keys);
    by_root.removed = vec![key(CAROL)];
    by_root.keys_post.remove(&key(CAROL));
    with_registry(&mut by_root, &scene, &reg, &cleaned);
    assert_eq!(accepted(&state, &by_root), cleaned);
}

#[test]
fn k3_v7d_a_co_owner_kicks_his_own_admin_and_the_owners_but_not_a_foreign_one() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let cleaned = without(&reg, &[key(DAVE)]);
    let mut foreign = facts(key(CAROL), &keys);
    foreign.removed = vec![key(DAVE)];
    foreign.keys_post.remove(&key(DAVE));
    with_registry(&mut foreign, &scene, &reg, &cleaned);
    assert_eq!(denial(&state, &foreign), Denial::ForeignAdminRemoval);

    let mut own = facts(key(BOB), &keys);
    own.removed = vec![key(DAVE)];
    own.keys_post.remove(&key(DAVE));
    with_registry(&mut own, &scene, &reg, &cleaned);
    assert_eq!(accepted(&state, &own), cleaned);

    let cleaned = without(&reg, &[key(ERIN)]);
    let mut owners_admin = facts(key(CAROL), &keys);
    owners_admin.removed = vec![key(ERIN)];
    owners_admin.keys_post.remove(&key(ERIN));
    with_registry(&mut owners_admin, &scene, &reg, &cleaned);
    assert_eq!(accepted(&state, &owners_admin), cleaned);
}

#[test]
fn k3_v8_a_key_change_carries_the_cleanup_and_nothing_else() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    // Dave changes his key: his old key dies, so his entry goes with it.
    let cleaned = without(&reg, &[key(DAVE)]);
    let mut rotate = facts(key(DAVE), &keys);
    rotate.committer_key_changed = true;
    rotate.keys_post.remove(&key(DAVE));
    rotate.keys_post.insert(key(MALLORY));
    with_registry(&mut rotate, &scene, &reg, &cleaned);
    assert_eq!(accepted(&state, &rotate), cleaned);

    let mut with_add = rotate.clone();
    with_add.added = vec![key(0x11)];
    with_add.keys_post.insert(key(0x11));
    assert_eq!(denial(&state, &with_add), Denial::KeyChangeCarriesMore);

    let mut with_edit = rotate.clone();
    let edited = plus(
        &cleaned,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, key(DAVE))],
    );
    with_registry(&mut with_edit, &scene, &reg, &edited);
    assert_eq!(denial(&state, &with_edit), Denial::KeyChangeCarriesMore);
}

#[test]
fn k3_v8a_the_root_does_not_change_his_own_key() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let keys = k2_keys(&scene);
    let state = k3_state(&scene, &reg, &keys);

    let mut owner_rotates = facts(scene.root(), &keys);
    owner_rotates.committer_key_changed = true;
    owner_rotates.keys_post.remove(&scene.root());
    owner_rotates.keys_post.insert(key(MALLORY));
    assert_eq!(denial(&state, &owner_rotates), Denial::RootKeyChanged);

    let mut member_rotates = facts(key(FRANK), &keys);
    member_rotates.committer_key_changed = true;
    member_rotates.keys_post.remove(&key(FRANK));
    member_rotates.keys_post.insert(key(MALLORY));
    assert!(validate_commit(&state, &member_rotates).is_ok(), "control");
}

#[test]
fn k3_v5_every_entry_of_the_new_registry_has_to_hold_at_the_next_epoch() {
    // A registry that carries an entry `F` drops cannot be edited until that
    // entry is dropped: I1 is checked, not deduced.
    let scene = Scene::new();
    let junk = Entry {
        role: 0x7F,
        ..Entry::admin(key(MALLORY), dest(MALLORY), 1, scene.root())
    };
    let reg = plus(&k2_registry(&scene), vec![junk]);
    let mut leaves: Vec<SigningKey> = reg.entries().iter().map(|e| e.subject_key).collect();
    leaves.extend([scene.root(), key(FRANK)]);
    let keys = keyset(&leaves);
    let state = k3_state(&scene, &reg, &keys);

    let with_new_admin = plus(
        &reg,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, scene.root())],
    );
    let mut commit = facts(scene.root(), &keys);
    with_registry(&mut commit, &scene, &reg, &with_new_admin);
    assert_eq!(denial(&state, &commit), Denial::EntryNotEffective);

    let swept = plus(
        &without(&reg, &[key(MALLORY)]),
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, scene.root())],
    );
    let mut sweep = facts(scene.root(), &keys);
    with_registry(&mut sweep, &scene, &reg, &swept);
    assert_eq!(accepted(&state, &sweep), swept);
}

// ----------------------------------------------------------------- K4: heir

#[test]
fn k4_a_subject_key_has_one_entry_so_the_heir_record_is_his_co_owner_record() {
    // The registry is keyed by subject_key (design §4.3: "У ключа в реестре
    // не больше одной записи"), so Bob cannot hold an Owner entry and a Heir
    // entry at once. The heir record therefore has to carry the co-ownership
    // too, or naming your co-owner your heir would demote him.
    let scene = Scene::new();
    assert!(Registry::new(vec![
        Entry::co_owner(key(BOB), dest(BOB), 1, scene.root()),
        scene.heir_entry(key(BOB), dest(BOB), 2),
    ])
    .is_err());
}

fn k4_scene(scene: &Scene) -> Registry {
    // Bob is the heir; Carol stays an ordinary co-owner. Bob's own entry IS
    // the heir entry — one entry per subject key.
    registry(vec![
        Entry::co_owner(key(CAROL), dest(CAROL), 1, scene.root()),
        scene.heir_entry(key(BOB), dest(BOB), 1),
        Entry::admin(key(ERIN), dest(ERIN), 2, scene.root()),
    ])
}

fn k4_keys(scene: &Scene) -> BTreeSet<SigningKey> {
    keyset(&[scene.root(), key(BOB), key(CAROL), key(ERIN), key(FRANK)])
}

#[test]
fn k4_the_heir_record_hands_over_no_root_while_the_owners_leaf_is_there() {
    let scene = Scene::new();
    let reg = k4_scene(&scene);
    let keys = k4_keys(&scene);
    let state = scene.state(&reg, &keys, EPOCH);
    let view = roles(&state);

    assert_eq!(view.root(), Some(scene.root()), "the owner is the root");
    assert_eq!(
        view.role_of_key(&key(BOB)),
        EffectiveRole::Owner,
        "co-owner"
    );
    assert!(view.heir().is_some(), "the record is read and verified");
    assert_eq!(view.co_owners().len(), MAX_CO_OWNERS, "Bob fills a slot");

    // Co-owner, and nothing more: the root's powers are not his yet.
    let cleaned = without(&reg, &[key(CAROL)]);
    let mut commit = facts(key(BOB), &keys);
    with_registry(&mut commit, &scene, &reg, &cleaned);
    assert_eq!(denial(&state, &commit), Denial::UnauthorizedRemoval);

    let mut kick = facts(key(BOB), &keys);
    kick.removed = vec![key(CAROL)];
    kick.keys_post.remove(&key(CAROL));
    with_registry(&mut kick, &scene, &reg, &cleaned);
    assert_eq!(denial(&state, &kick), Denial::CoOwnerRemoval);

    // And the delegation he issues is an ordinary co-owner's delegation.
    let delegated = plus(
        &reg,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, key(BOB))],
    );
    let mut delegate = facts(key(BOB), &keys);
    with_registry(&mut delegate, &scene, &reg, &delegated);
    assert_eq!(accepted(&state, &delegate), delegated);
}

#[test]
fn k4_the_signature_is_checked_inside_f() {
    let scene = Scene::new();
    let keys = keyset(&[
        scene.root(),
        key(BOB),
        key(CAROL),
        key(ERIN),
        key(FRANK),
        key(MALLORY),
    ]);
    let gone = keyset(&[key(BOB), key(CAROL), key(ERIN), key(FRANK), key(MALLORY)]);

    let sound = k4_scene(&scene);
    let state = scene.state(&sound, &gone, EPOCH);
    assert_eq!(roles(&state).root(), Some(key(BOB)), "control: activated");

    let mut cases = 0usize;
    for (name, entry) in [
        ("one bit of the signature flipped", {
            let mut entry = scene.heir_entry(key(BOB), dest(BOB), 1);
            let mut signature = entry.signature.expect("signature");
            signature[0] ^= 0x01;
            entry.signature = Some(signature);
            entry
        }),
        ("no signature at all", {
            Entry::heir(key(BOB), dest(BOB), 1, scene.root(), [0u8; ED25519_SIG_LEN])
        }),
        ("signed for another group", {
            scene.heir_entry_in(b"another-group", key(BOB), dest(BOB), 1)
        }),
        ("the fields were re-dated after signing", {
            let entry = scene.heir_entry(key(BOB), dest(BOB), 1);
            Entry::heir(
                key(BOB),
                dest(BOB),
                2,
                scene.root(),
                entry.signature.expect("signature"),
            )
        }),
        ("the subject was swapped after signing", {
            let entry = scene.heir_entry(key(BOB), dest(BOB), 1);
            Entry::heir(
                key(MALLORY),
                dest(BOB),
                1,
                scene.root(),
                entry.signature.expect("signature"),
            )
        }),
        ("issued by someone who is not the owner", {
            let mallory = PrivateIdentity::generate();
            let unsigned = Entry::heir(
                key(BOB),
                dest(BOB),
                1,
                mallory.public().sign_pub_bytes(),
                [0u8; ED25519_SIG_LEN],
            );
            let signature = mallory.sign(&unsigned.signed_message(GROUP_ID));
            Entry::heir(
                key(BOB),
                dest(BOB),
                1,
                mallory.public().sign_pub_bytes(),
                signature,
            )
        }),
    ] {
        let reg = plus(&without(&sound, &[key(BOB), key(MALLORY)]), vec![entry]);
        let state = scene.state(&reg, &gone, EPOCH);
        let view = roles(&state);
        assert!(view.heir().is_none(), "case: {name}");
        assert_eq!(view.root(), None, "case: {name}");
        // And with the owner still there, the forged record is just as dead.
        let state = scene.state(&reg, &keys, EPOCH);
        assert!(roles(&state).heir().is_none(), "case: {name}");
        cases += 1;
    }
    assert_eq!(cases, 6, "forgery cases walked");
}

#[test]
fn k4_two_heir_entries_name_nobody() {
    let scene = Scene::new();
    let reg = registry(vec![
        scene.heir_entry(key(BOB), dest(BOB), 1),
        scene.heir_entry(key(CAROL), dest(CAROL), 1),
    ]);
    let gone = keyset(&[key(BOB), key(CAROL)]);
    let state = scene.state(&reg, &gone, EPOCH);
    let view = roles(&state);
    assert!(view.heir().is_none());
    assert_eq!(view.root(), None);
}

#[test]
fn k4_activation_hands_the_root_over_and_the_registry_survives_it() {
    let scene = Scene::new();
    let reg = k4_scene(&scene);
    let keys = k4_keys(&scene);
    let state = scene.state(&reg, &keys, EPOCH);

    // The owner walks out by his own proposal, Bob commits it.
    let mut exit = facts(key(BOB), &keys);
    exit.removed = vec![scene.root()];
    exit.self_removed = vec![scene.root()];
    exit.keys_post.remove(&scene.root());
    assert_eq!(accepted(&state, &exit), reg, "nothing to clean up");

    let after = keyset(&[key(BOB), key(CAROL), key(ERIN), key(FRANK)]);
    let post = scene.state(&reg, &after, EPOCH + 1);
    let view = roles(&post);

    assert_eq!(view.root(), Some(key(BOB)), "the heir is the root now");
    assert_eq!(view.role_of_key(&key(BOB)), EffectiveRole::Owner);
    assert_eq!(view.dest_of_key(&key(BOB)), Some(dest(BOB)), "his own dest");
    assert_eq!(
        view.role_of_dest(&dest(BOB)),
        EffectiveRole::Owner,
        "and by dest"
    );
    // Nothing else moved: Carol and Erin keep what the old owner gave them.
    assert_eq!(view.role_of_key(&key(CAROL)), EffectiveRole::Owner);
    assert_eq!(view.role_of_key(&key(ERIN)), EffectiveRole::Admin);
    assert_eq!(view.role_of_key(&key(FRANK)), EffectiveRole::Member);
}

#[test]
fn k4_the_activated_heir_holds_every_power_of_the_root() {
    let scene = Scene::new();
    let reg = k4_scene(&scene);
    let after = keyset(&[key(BOB), key(CAROL), key(ERIN), key(FRANK)]);
    let post = scene.state(&reg, &after, EPOCH + 1);

    // V7b: he removes a co-owner, which nobody but the root may do.
    let cleaned = without(&reg, &[key(CAROL)]);
    let mut kick = facts(key(BOB), &after);
    kick.removed = vec![key(CAROL)];
    kick.keys_post.remove(&key(CAROL));
    with_registry(&mut kick, &scene, &reg, &cleaned);
    assert_eq!(accepted(&post, &kick), cleaned);

    let mut by_carol = facts(key(CAROL), &after);
    by_carol.removed = vec![key(BOB)];
    by_carol.keys_post.remove(&key(BOB));
    assert_eq!(denial(&post, &by_carol), Denial::OwnerLeafRemoved);

    // V5: he appoints a co-owner, and the slot count is his to spend.
    let appointed = plus(
        &without(&reg, &[key(CAROL)]),
        vec![Entry::co_owner(
            key(FRANK),
            dest(FRANK),
            EPOCH + 1,
            key(BOB),
        )],
    );
    let mut appoint = facts(key(BOB), &after);
    with_registry(&mut appoint, &scene, &reg, &appointed);
    assert_eq!(accepted(&post, &appoint), appointed);

    // V8a: and he may not rotate his own key out of the tree.
    let mut rotate = facts(key(BOB), &after);
    rotate.committer_key_changed = true;
    rotate.keys_post.remove(&key(BOB));
    rotate.keys_post.insert(key(MALLORY));
    assert_eq!(denial(&post, &rotate), Denial::RootKeyChanged);
}

#[test]
fn k4_the_activated_heir_names_the_next_one_with_his_own_key() {
    // TASK-136 (design §13.3, OQ3): the link the activated heir writes is
    // signed with his own key, and `F` checks it against him — the previous
    // root — and not against the binding.
    let scene = Scene::new();
    let bob = PrivateIdentity::generate();
    let reg = registry(vec![
        Entry::co_owner(key(CAROL), dest(CAROL), 1, scene.root()),
        link(&scene.owner, bob.public().sign_pub_bytes(), dest(BOB), 1),
    ]);
    let bob_key = bob.public().sign_pub_bytes();
    let after = keyset(&[bob_key, key(CAROL), key(FRANK)]);
    let post = scene.state(&reg, &after, EPOCH + 1);
    assert_eq!(roles(&post).root(), Some(bob_key), "control: activated");

    let named = plus(&reg, vec![link(&bob, key(FRANK), dest(FRANK), EPOCH + 1)]);
    let mut commit = facts(bob_key, &after);
    with_registry(&mut commit, &scene, &reg, &named);
    assert_eq!(accepted(&post, &commit), named);

    // A link without his signature is refused by `F`, through the closing
    // check.
    let unsigned = Entry::heir(
        key(FRANK),
        dest(FRANK),
        EPOCH + 1,
        bob_key,
        [0u8; ED25519_SIG_LEN],
    );
    let forged = plus(&reg, vec![unsigned]);
    let mut commit = facts(bob_key, &after);
    with_registry(&mut commit, &scene, &reg, &forged);
    assert_eq!(denial(&post, &commit), Denial::EntryNotEffective);

    // Two links from one issuer name nobody, so `V` refuses the second.
    let keys = keyset(&[scene.root(), bob_key, key(CAROL), key(FRANK)]);
    let pre = scene.state(&reg, &keys, EPOCH);
    let second = plus(&reg, vec![scene.heir_entry(key(FRANK), dest(FRANK), EPOCH)]);
    let mut commit = facts(scene.root(), &keys);
    with_registry(&mut commit, &scene, &reg, &second);
    assert_eq!(denial(&pre, &commit), Denial::TooManyHeirs);
}

#[test]
fn k4_the_state_after_activation_converges_and_the_record_is_what_carries_it() {
    // Decision 1 (2026-09-21): the heir "becomes an ordinary owner over
    // time". This arm measures what "over time" can mean, because the maintainer
    // reading — the heir writes himself an Owner entry and drops the Heir
    // record — is marked UNCONFIRMED in §13.2 and this is the instrument.
    let scene = Scene::new();
    let reg = k4_scene(&scene);
    let after = keyset(&[key(BOB), key(CAROL), key(ERIN), key(FRANK)]);
    let post = scene.state(&reg, &after, EPOCH + 1);

    // (a) The conversion commit: Bob replaces the Heir record with a
    // self-issued Owner entry. Refused — at E+2 that entry has no issuer
    // left, so it is exactly the wipe the design warns about.
    let converted = plus(
        &without(&reg, &[key(BOB)]),
        vec![Entry::co_owner(key(BOB), dest(BOB), EPOCH + 1, key(BOB))],
    );
    let mut convert = facts(key(BOB), &after);
    with_registry(&mut convert, &scene, &reg, &converted);
    assert_eq!(denial(&post, &convert), Denial::EntryNotEffective);

    // And the state that commit wanted to install is indeed rootless.
    let would_be = scene.state(&converted, &after, EPOCH + 2);
    let view = roles(&would_be);
    assert_eq!(view.root(), None, "a self-issued Owner entry is not a root");
    assert_eq!(view.role_of_key(&key(BOB)), EffectiveRole::Member);

    // (b) Dropping the record alone is allowed — it is his own — and the
    // price is named: the group has no root from then on.
    let dropped = without(&reg, &[key(BOB)]);
    let mut drop_it = facts(key(BOB), &after);
    with_registry(&mut drop_it, &scene, &reg, &dropped);
    assert_eq!(accepted(&post, &drop_it), dropped, "abdication");
    let abdicated = scene.state(&dropped, &after, EPOCH + 2);
    let view = roles(&abdicated);
    assert_eq!(view.root(), None);
    assert_eq!(view.role_of_key(&key(CAROL)), EffectiveRole::Owner, "kept");

    // (c) What convergence there is needs no commit at all: from activation
    // on, `F` answers about Bob exactly what it answers about an owner, and
    // it keeps answering that after an ordinary commit of his.
    let appointed = plus(
        &reg,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH + 1, key(BOB))],
    );
    let mut appoint = facts(key(BOB), &after);
    with_registry(&mut appoint, &scene, &reg, &appointed);
    assert_eq!(accepted(&post, &appoint), appointed);

    let later = scene.state(&appointed, &after, EPOCH + 2);
    let view = roles(&later);
    assert_eq!(view.root(), Some(key(BOB)), "still the root two epochs on");
    assert_eq!(view.role_of_key(&key(BOB)), EffectiveRole::Owner);
    assert_eq!(view.role_of_key(&key(FRANK)), EffectiveRole::Admin);
    // His record is the link that verifies him now; no heir comes after him.
    assert_eq!(
        view.chain()
            .iter()
            .map(|e| e.subject_key)
            .collect::<Vec<_>>(),
        vec![key(BOB)]
    );
    assert!(view.heir().is_none());
}

#[test]
fn k4_a_group_with_no_root_has_no_root_and_v_does_not_invent_one() {
    let scene = Scene::new();
    let reg = k2_registry(&scene);
    let orphaned = keyset(&[key(BOB), key(CAROL), key(DAVE), key(ERIN), key(FRANK)]);
    let state = scene.state(&reg, &orphaned, EPOCH);
    let view = roles(&state);

    assert_eq!(view.root(), None);
    assert_eq!(
        view.role_of_key(&key(BOB)),
        EffectiveRole::Owner,
        "co-owner"
    );
    assert_eq!(view.role_of_key(&key(DAVE)), EffectiveRole::Admin);

    // No root means nobody demotes a co-owner: the `K = root` branch must not
    // match a `None` root.
    let cleaned = without(&reg, &[key(CAROL)]);
    let mut commit = facts(key(BOB), &orphaned);
    with_registry(&mut commit, &scene, &reg, &cleaned);
    assert_eq!(denial(&state, &commit), Denial::UnauthorizedRemoval);

    // But a co-owner still runs the group he can run.
    let appointed = plus(
        &reg,
        vec![Entry::admin(key(FRANK), dest(FRANK), EPOCH, key(BOB))],
    );
    let mut appoint = facts(key(BOB), &orphaned);
    with_registry(&mut appoint, &scene, &reg, &appointed);
    assert_eq!(accepted(&state, &appoint), appointed);
}

#[test]
fn k4_the_role_byte_and_the_entry_length_move_together() {
    assert_eq!(EntryRole::from_u8(ROLE_BYTE_OWNER), Some(EntryRole::Owner));
    assert_eq!(EntryRole::from_u8(ROLE_BYTE_ADMIN), Some(EntryRole::Admin));
    assert_eq!(EntryRole::from_u8(ROLE_BYTE_HEIR), Some(EntryRole::Heir));
    assert_eq!(EntryRole::from_u8(3), None);
    assert_eq!(EntryRole::Owner.to_u8(), 0);
    assert_eq!(EntryRole::Admin.to_u8(), 1);
    assert_eq!(EntryRole::Heir.to_u8(), 2);
    assert_eq!(ENTRY_LEN, 97);
    assert_eq!(HEIR_ENTRY_LEN, 161);
    assert_eq!(MAX_CO_OWNERS, 2);
    assert_eq!(MAX_ROLE_REGISTRY_ENTRIES, 16);
    assert_eq!(ROLE_REGISTRY_EXTENSION_TYPE, 0xFF50);
}

// ------------------------------------------------------- K5: the heir chain

/// A link of the succession chain naming `subject`, issued and signed by
/// `issuer`.
fn link(issuer: &PrivateIdentity, subject: SigningKey, subject_dest: Dest, since: u64) -> Entry {
    let issuer_key = issuer.public().sign_pub_bytes();
    let unsigned = Entry::heir(
        subject,
        subject_dest,
        since,
        issuer_key,
        [0u8; ED25519_SIG_LEN],
    );
    let signature = issuer.sign(&unsigned.signed_message(GROUP_ID));
    Entry::heir(subject, subject_dest, since, issuer_key, signature)
}

/// Successors with real keys, since each signs the link after his own.
fn successors(count: usize) -> Vec<PrivateIdentity> {
    (0..count).map(|_| PrivateIdentity::generate()).collect()
}

fn key_of(id: &PrivateIdentity) -> SigningKey {
    id.public().sign_pub_bytes()
}

fn successor_dest(index: usize) -> Dest {
    dest(0x40 + u8::try_from(index).expect("tag"))
}

/// The chain written straight into a registry, link `i` issued by the
/// `i - 1`-th successor (the owner for the first).
fn chain_registry(scene: &Scene, heirs: &[PrivateIdentity]) -> Registry {
    let mut entries = Vec::new();
    let mut issuer = &scene.owner;
    for (index, heir) in heirs.iter().enumerate() {
        let since = 1 + u64::try_from(index).expect("since");
        entries.push(link(issuer, key_of(heir), successor_dest(index), since));
        issuer = heir;
    }
    registry(entries)
}

#[test]
fn k5_a_chain_of_the_full_depth_is_built_through_v_and_read_by_a_newcomer() {
    let scene = Scene::new();
    let heirs = successors(MAX_HEIR_CHAIN_DEPTH);
    let mut keys = keyset(&[scene.root(), key(FRANK)]);
    keys.extend(heirs.iter().map(key_of));
    let mut reg = Registry::default();
    let mut epoch = EPOCH;
    let mut issuer = &scene.owner;

    let mut handovers = 0usize;
    for (index, heir) in heirs.iter().enumerate() {
        let root = key_of(issuer);
        let state = scene.state(&reg, &keys, epoch);
        assert_eq!(roles(&state).root(), Some(root), "step {index}");

        // The root names his heir, signing the link with his own key.
        let named = plus(
            &reg,
            vec![link(issuer, key_of(heir), successor_dest(index), epoch)],
        );
        let mut appoint = facts(root, &keys);
        with_registry(&mut appoint, &scene, &reg, &named);
        reg = accepted(&state, &appoint);
        epoch += 1;

        // And walks out. The heir commits it with no registry edit: the link
        // that verifies the heir hangs off the leaver, so nothing is cleaned.
        let state = scene.state(&reg, &keys, epoch);
        let mut exit = facts(key_of(heir), &keys);
        exit.removed = vec![root];
        exit.self_removed = vec![root];
        exit.keys_post.remove(&root);
        assert_eq!(accepted(&state, &exit), reg, "step {index}");
        keys = exit.keys_post;
        epoch += 1;
        issuer = heir;
        handovers += 1;
    }
    assert_eq!(handovers, MAX_HEIR_CHAIN_DEPTH, "handovers walked");
    assert_eq!(reg.entries().len(), MAX_HEIR_CHAIN_DEPTH, "no link cleaned");

    // The newcomer has the bytes and nothing else: none of the handovers.
    let seen = Registry::decode(&reg.encode()).expect("decode");
    let state = scene.state(&seen, &keys, epoch);
    let view = roles(&state);
    let last = key_of(&heirs[MAX_HEIR_CHAIN_DEPTH - 1]);
    assert_eq!(view.root(), Some(last), "the last heir is the root");
    assert_eq!(
        view.chain().len(),
        MAX_HEIR_CHAIN_DEPTH,
        "every link verified"
    );
    assert_eq!(view.role_of_key(&key(FRANK)), EffectiveRole::Member);
    assert_eq!(
        view.role_of_dest(&successor_dest(MAX_HEIR_CHAIN_DEPTH - 1)),
        EffectiveRole::Owner
    );
}

#[test]
fn k5_a_link_past_the_depth_is_refused_by_v_and_not_followed_by_f() {
    let scene = Scene::new();
    let heirs = successors(MAX_HEIR_CHAIN_DEPTH + 1);
    let full = chain_registry(&scene, &heirs[..MAX_HEIR_CHAIN_DEPTH]);
    let last = &heirs[MAX_HEIR_CHAIN_DEPTH - 1];
    let ninth = &heirs[MAX_HEIR_CHAIN_DEPTH];
    let keys = keyset(&[key_of(last), key_of(ninth)]);
    let state = scene.state(&full, &keys, EPOCH);
    assert_eq!(
        roles(&state).root(),
        Some(key_of(last)),
        "control: full depth"
    );

    let over = plus(
        &full,
        vec![link(
            last,
            key_of(ninth),
            successor_dest(MAX_HEIR_CHAIN_DEPTH),
            EPOCH,
        )],
    );
    let mut commit = facts(key_of(last), &keys);
    with_registry(&mut commit, &scene, &full, &over);
    assert_eq!(denial(&state, &commit), Denial::HeirChainTooDeep);

    // Written into the state anyway, the ninth link names nobody.
    let only_ninth = keyset(&[key_of(ninth)]);
    let state = scene.state(&over, &only_ninth, EPOCH + 1);
    let view = roles(&state);
    assert_eq!(view.root(), None);
    assert_eq!(view.role_of_key(&key_of(ninth)), EffectiveRole::Member);
}

#[test]
fn k5_a_link_not_signed_by_the_previous_root_is_dropped_by_f() {
    let scene = Scene::new();
    let heirs = successors(3);
    let sound = chain_registry(&scene, &heirs);
    let tail = key_of(&heirs[2]);
    let keys = keyset(&[tail]);
    let state = scene.state(&sound, &keys, EPOCH);
    assert_eq!(roles(&state).root(), Some(tail), "control: the sound chain");

    let middle = key_of(&heirs[1]);
    let both = keyset(&[middle, tail]);
    let stranger = PrivateIdentity::generate();
    let signed_by = |signer: &PrivateIdentity, issuer_key: SigningKey| {
        let unsigned = Entry::heir(
            tail,
            successor_dest(2),
            3,
            issuer_key,
            [0u8; ED25519_SIG_LEN],
        );
        let signature = signer.sign(&unsigned.signed_message(GROUP_ID));
        Entry::heir(tail, successor_dest(2), 3, issuer_key, signature)
    };
    let mut cases = 0usize;
    for (name, forged) in [
        ("signed by the owner", signed_by(&scene.owner, middle)),
        (
            "signed by the subject himself",
            signed_by(&heirs[2], middle),
        ),
        (
            "issued and signed by a stranger",
            signed_by(&stranger, key_of(&stranger)),
        ),
    ] {
        let reg = plus(&without(&sound, &[tail]), vec![forged]);
        let state = scene.state(&reg, &both, EPOCH);
        let view = roles(&state);
        assert_eq!(view.root(), Some(middle), "case: {name}");
        assert!(view.heir().is_none(), "case: {name}: no successor");
        assert_eq!(
            view.role_of_key(&tail),
            EffectiveRole::Member,
            "case: {name}"
        );
        assert_eq!(
            view.chain().len(),
            2,
            "case: {name}: the sound prefix up to the root stays"
        );
        cases += 1;
    }
    assert_eq!(cases, 3, "forgery cases walked");
}

#[test]
fn k5_the_cleanup_keeps_the_links_the_chain_needs_and_nothing_more() {
    let scene = Scene::new();
    let heirs = successors(2);
    let (first, second) = (key_of(&heirs[0]), key_of(&heirs[1]));
    // The first heir, as the root, appointed Erin; the second is his heir.
    let reg = plus(
        &chain_registry(&scene, &heirs),
        vec![Entry::admin(key(ERIN), dest(ERIN), 3, first)],
    );
    let keys = keyset(&[first, second, key(ERIN), key(FRANK)]);
    let state = scene.state(&reg, &keys, EPOCH);
    assert_eq!(roles(&state).root(), Some(first), "control");

    // The root leaves: his link stays, and so does the admin he appointed.
    assert_eq!(
        cleanup(&reg, &keyset(&[second, key(ERIN), key(FRANK)])),
        reg
    );
    let mut exit = facts(second, &keys);
    exit.removed = vec![first];
    exit.self_removed = vec![first];
    exit.keys_post.remove(&first);
    assert_eq!(accepted(&state, &exit), reg);
    let keys = exit.keys_post;
    let state = scene.state(&reg, &keys, EPOCH + 1);
    let view = roles(&state);
    assert_eq!(view.root(), Some(second));
    assert_eq!(
        view.role_of_key(&key(ERIN)),
        EffectiveRole::Admin,
        "a past root's admin"
    );
    // A root's own link takes no co-owner seat.
    assert!(view.co_owners().is_empty());

    // The last root leaves too: nothing hangs off the chain any more, so it
    // goes whole, and the admin of the dropped link with it.
    let emptied = cleanup(&reg, &keyset(&[key(ERIN), key(FRANK)]));
    assert_eq!(emptied, Registry::default());
    let mut exit = facts(key(FRANK), &keys);
    exit.removed = vec![second];
    exit.self_removed = vec![second];
    exit.keys_post.remove(&second);
    assert_eq!(denial(&state, &exit), Denial::RegistryNotCleaned);
    with_registry(&mut exit, &scene, &reg, &emptied);
    assert_eq!(accepted(&state, &exit), emptied);
}
