// SPDX-License-Identifier: Apache-2.0
//! The two state machines of the in-Link PQ upgrade: the outcomes they
//! produce, the initiator (M1, M2, M4) and the responder (M2, M3). The
//! codec, the signatures and the ADV gate stay in `link_upgrade.rs`, which
//! re-exports these items. Moved out of `link_upgrade.rs` verbatim
//! (TASK-322).

use super::*;

// ───────────────────────────────── outcomes ───────────────────────────────────

/// The peer an upgrade proved: an address recomputed from a PQ-bound identity
/// (§3.6 I4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// `dest_R` at I; `addr_I` at R.
    pub address: [u8; ADDRESS_LEN],
    /// The hybrid identity behind the address.
    pub identity: PublicIdentity,
}

/// A finished upgrade: the new Link base and the proved peer.
pub struct UpgradeOutcome {
    /// `base'`, 64 bytes; replaces the Link key (§5.3).
    pub base: Zeroizing<[u8; LINK_SESSION_BASE_LEN]>,
    /// The peer, proved by Ed25519 and ML-DSA-65 over the transcript.
    pub peer: VerifiedPeer,
}

impl std::fmt::Debug for UpgradeOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeOutcome")
            .field("peer", &self.peer.address)
            .finish_non_exhaustive()
    }
}

// ───────────────────────────────── initiator ──────────────────────────────────

/// What I knows about R's key before the upgrade (§4.1).
#[derive(Clone, Debug)]
pub enum ResponderKey {
    /// A PQ-bound identity. Its address is recomputed with `name_hash` of the
    /// target destination, never trusted from the table.
    Bound {
        /// R's PQ-bound public identity, which σ_R is checked against.
        identity: PublicIdentity,
        /// Name hash of the target destination, used to recompute `dest_R`.
        name_hash: [u8; NAME_HASH_LEN],
    },
    /// Core keys only: M1 asks for R's part A, M2 must carry it.
    NeedsBundle {
        /// R's core keys (X25519 + Ed25519, no ML-DSA), which part A is
        /// verified against.
        core: PublicIdentity,
    },
}

impl ResponderKey {
    fn wants_part_a(&self) -> bool {
        matches!(self, Self::NeedsBundle { .. })
    }
}

/// I after M1 is built, waiting for M2.
pub struct InitiatorAwaitResp {
    pub(super) tb: Tb,
    eph: InitiatorEphemeral,
    pub(super) m1: Vec<u8>,
    pub(super) ctx: [u8; LINK_UPGRADE_CONTEXT_LEN],
    pub(super) supported: VersionSet,
    responder: ResponderKey,
    /// The destination I acts for: its `name_hash` goes into I's part A, its
    /// address binds `me` at M2 to the identity of M1.
    my_name_hash: [u8; NAME_HASH_LEN],
    my_address: [u8; ADDRESS_LEN],
    /// The secret of the contact pair whose rendezvous address the Link was
    /// opened on: M2 must come sealed under it.
    pair: Option<Zeroizing<[u8; PAIR_SECRET_LEN]>>,
}

impl InitiatorAwaitResp {
    /// This Link was opened on a rendezvous address of the pair holding
    /// `pair`: an M2 that is not sealed under it is refused. To be set before
    /// the ACK, whose gate reads [`InitiatorAwaitResp::expected_m2_lens`].
    pub fn on_pair_link(mut self, pair: Zeroizing<[u8; PAIR_SECRET_LEN]>) -> Self {
        self.pair = Some(pair);
        self
    }

    /// M1, to be sent as a Resource without compression after the ACK.
    pub fn m1(&self) -> &[u8] {
        &self.m1
    }

    /// `m1_len` of ANNOUNCE.
    pub fn m1_len(&self) -> u16 {
        u16::try_from(self.m1.len()).expect("M1 is at most M1_WITH_CLAIM_LEN, the longest")
    }

    /// Lengths an M2 advertisement may have: the union over the versions I
    /// offered that the codec knows, with I's part-A flag (§3.2 item 3).
    pub fn expected_m2_lens(&self) -> Vec<usize> {
        let want_part_a = self.responder.wants_part_a();
        let len = if self.pair.is_some() {
            m2_sealed_len
        } else {
            m2_len
        };
        self.supported
            .iter()
            .filter_map(|v| len(v, want_part_a))
            .collect()
    }
}

impl std::fmt::Debug for InitiatorAwaitResp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorAwaitResp")
            .field("tb", &self.tb)
            .field("supported", &self.supported)
            .finish_non_exhaustive()
    }
}

/// I after M3 is built, waiting for M4.
pub struct InitiatorAwaitDone {
    version: u8,
    base: Zeroizing<[u8; LINK_SESSION_BASE_LEN]>,
    peer: VerifiedPeer,
}

impl InitiatorAwaitDone {
    /// The version R selected; M4 must carry it.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// `base'`, to open M4 with before switching (§3.5 I2).
    pub fn pending_base(&self) -> &[u8; LINK_SESSION_BASE_LEN] {
        &self.base
    }

    /// R as M2 proved it: I1.7 saves a part A from M2 as a binding before M4.
    pub fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }
}

impl std::fmt::Debug for InitiatorAwaitDone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorAwaitDone")
            .field("version", &self.version)
            .field("peer", &self.peer.address)
            .finish_non_exhaustive()
    }
}

/// I0/I1: build M1, after the checks that need nothing from R.
///
/// - `supported` is I's `supported_versions` (its config); M1 offers only the
///   versions this codec can parse, symmetric to R1.3. None ⇒
///   `NoCommonVersion`, nothing is sent.
/// - A [`ResponderKey::Bound`] key must recompute to `dest_R` of `tb` (I1.4,
///   checked before M1 rather than at M2) ⇒ `ResponderAddrMismatch`.
/// - `my_dest` is the destination I acts for on this leg (§3.3); its
///   `name_hash` goes into I's part A. It must be `me`'s ⇒
///   `WrongLocalDestination`. On the peer leg (`claim`) it must be `me`'s
///   `lxmf.propagation` — the only address R can verify a claim to — and the
///   claim is to that recomputed address, so the claim and M3 cannot
///   disagree (R2.3).
pub fn initiator_start(
    tb: Tb,
    supported: VersionSet,
    responder: ResponderKey,
    me: &PrivateIdentity,
    my_dest: &Destination,
    claim: bool,
) -> Result<InitiatorAwaitResp, UpgradeError> {
    start_m1(tb, supported, responder, me, my_dest, claim, None)
}

/// [`initiator_start`] without a claim, showing the lane ticket a past
/// upgrade with this responder left (§17.2).
pub fn initiator_start_with_ticket(
    tb: Tb,
    supported: VersionSet,
    responder: ResponderKey,
    me: &PrivateIdentity,
    my_dest: &Destination,
    ticket: [u8; LANE_TICKET_LEN],
) -> Result<InitiatorAwaitResp, UpgradeError> {
    start_m1(tb, supported, responder, me, my_dest, false, Some(ticket))
}

fn start_m1(
    tb: Tb,
    supported: VersionSet,
    responder: ResponderKey,
    me: &PrivateIdentity,
    my_dest: &Destination,
    claim: bool,
    ticket: Option<[u8; LANE_TICKET_LEN]>,
) -> Result<InitiatorAwaitResp, UpgradeError> {
    let supported = supported.intersect(LINK_PQ_KNOWN_VERSIONS);
    if supported == VersionSet::EMPTY {
        return Err(UpgradeError::NoCommonVersion);
    }
    if let ResponderKey::Bound {
        identity,
        name_hash,
    } = &responder
    {
        let recomputed = compute_destination_hash_from_name_hash(name_hash, &identity.hash());
        if !identity.is_pq_bound() || recomputed != tb.dest_r() {
            return Err(UpgradeError::ResponderAddrMismatch);
        }
    }
    let my_address = compute_destination_hash_from_name_hash(&my_dest.name_hash, &me.hash());
    let claimable = !claim || propagation_address(&me.public()) == Some(my_address);
    if my_address != my_dest.hash || !claimable {
        return Err(UpgradeError::WrongLocalDestination);
    }
    let (eph, bundle) = pqxdh::initiator_start();
    let claim = claim.then(|| PeerClaim {
        addr: my_address,
        signature: sign_peer_claim(me, &tb),
    });
    let mut flags = 0;
    if responder.wants_part_a() {
        flags |= M1_FLAG_WANT_RESPONDER_PART_A;
    }
    if claim.is_some() {
        flags |= M1_FLAG_PEER_CLAIM;
    }
    if ticket.is_some() {
        flags |= M1_FLAG_LANE_TICKET;
    }
    let m1 = encode_m1(flags, supported, &bundle, claim.as_ref(), ticket.as_ref());
    let ctx = upgrade_context(&tb, &m1);
    Ok(InitiatorAwaitResp {
        tb,
        eph,
        m1,
        ctx,
        supported,
        responder,
        my_name_hash: my_dest.name_hash,
        my_address,
        pair: None,
    })
}

/// I1: check M2 and build M3. `me` must be the identity [`initiator_start`]
/// was given ⇒ otherwise `WrongLocalDestination`, before any work; I's part A
/// carries the `name_hash` of its `my_dest`.
pub fn initiator_on_m2(
    state: InitiatorAwaitResp,
    m2: &[u8],
    me: &PrivateIdentity,
    base_classic: &[u8; LINK_SESSION_BASE_LEN],
) -> Result<(InitiatorAwaitDone, Vec<u8>), UpgradeError> {
    let InitiatorAwaitResp {
        tb,
        eph,
        ctx,
        supported,
        responder,
        my_name_hash,
        my_address,
        pair,
        ..
    } = state;
    if compute_destination_hash_from_name_hash(&my_name_hash, &me.hash()) != my_address {
        return Err(UpgradeError::WrongLocalDestination);
    }
    let want_part_a = responder.wants_part_a();
    let head = parse_m2_head(m2, supported, want_part_a, pair.is_some())?;

    // A pair Link: σ_R and part A are under the pair's key, which needs the
    // hybrid secret first. Elsewhere the secret waits for σ_R, as before.
    let mut eph = Some(eph);
    let mut finish = || match eph.take() {
        Some(eph) => pqxdh::initiator_finish(eph, &head.response, &ctx).map_err(from_pqxdh),
        None => unreachable!("the hybrid secret is derived once"),
    };
    let (tail, early_hyb) = match &pair {
        Some(pair) => {
            let hyb = finish()?;
            let opened = Zeroizing::new(open_m2_tail(&tb.link_id(), &ctx, m2, &hyb, pair)?);
            (parse_m2_tail(&opened, want_part_a)?, Some(hyb))
        }
        None => (parse_m2_tail(&m2[M2_PART_A_AT..], want_part_a)?, None),
    };

    // I1.4: the identity σ_R is checked against recomputes to dest_R. A Bound
    // key was recomputed by `initiator_start`.
    let dest_r = tb.dest_r();
    let responder_identity = match &responder {
        ResponderKey::Bound { identity, .. } => identity.clone(),
        ResponderKey::NeedsBundle { core } => tail
            .part_a
            .as_ref()
            .ok_or(CodecError::Malformed { what: "M2 part A" })?
            .verify(&dest_r, core)
            .map_err(|_| UpgradeError::ResponderAddrMismatch)?,
    };

    // I1.5: both halves of σ_R.
    let unsigned = [&m2[..M2_PART_A_AT], &tail.part_a_bytes[..]].concat();
    let th2 = th2_of(&ctx, &unsigned);
    if !verify_hybrid(&responder_identity, LABEL_RESPONDER, &th2, &tail.sig) {
        return Err(UpgradeError::BadResponderSig);
    }

    // I1.6: hybrid secret, M3, and the keys it leads to.
    let hyb = match early_hyb {
        Some(hyb) => hyb,
        None => finish()?,
    };
    let k_hs = derive_k_hs(&hyb, &th2);
    let core_i = me.public_bytes();
    let part_a_i = PqBundlePartA {
        mldsa_public: me.mldsa_public_bytes(),
        name_hash: my_name_hash,
    }
    .to_bytes();
    let flags3 = 0;
    let th3 = th3_of(&th2, &tail.sig, flags3, &core_i, &part_a_i);
    let sig_i = sign_initiator(me, &th3);
    let plaintext = encode_m3_plaintext(flags3, &core_i, &part_a_i, &sig_i);
    let m3 = seal_m3(&tb.link_id(), head.version, &k_hs, &plaintext);
    let th4 = th4_of(&th3, &sig_i);
    let base = derive_link_base(&hyb, base_classic, &th4);

    Ok((
        InitiatorAwaitDone {
            version: head.version,
            base,
            peer: VerifiedPeer {
                address: dest_r,
                identity: responder_identity,
            },
        },
        m3,
    ))
}

/// What a `0x13` packet opened under `base'` was to I in `AwaitDone`.
#[derive(Debug)]
pub enum DoneStep {
    /// M4 of the selected version: the Link switches to `base'`.
    Upgraded(UpgradeOutcome),
    /// Not an M4 — wrong length, magic or type. Context is outside the AAD, so
    /// a packet whose context was rewritten to `0x13` on the path lands here:
    /// dropped, not fatal (§3.2 item 5). The state is handed back.
    NotM4(InitiatorAwaitDone),
    /// `UPG_REFUSED` (TASK-595): R, proved by M2 and holding `base'`, will
    /// not keep this Link; the reason is one of `REFUSAL_*`. The upgrade is
    /// over and the Link closes.
    Refused(u8),
}

/// I2: a `0x13` packet, already opened under
/// [`InitiatorAwaitDone::pending_base`]. An M4 carrying the version of M2
/// finishes the upgrade; an M4 of another version is `Failed`; anything else
/// is [`DoneStep::NotM4`].
pub fn initiator_on_m4(
    state: InitiatorAwaitDone,
    m4_plain: &[u8],
) -> Result<DoneStep, UpgradeError> {
    match parse_m4(m4_plain, state.version) {
        Ok(()) => Ok(DoneStep::Upgraded(UpgradeOutcome {
            base: state.base,
            peer: state.peer,
        })),
        Err(err @ CodecError::UnexpectedVersion { .. }) => Err(err.into()),
        Err(_) => match parse_refused(m4_plain, state.version) {
            Ok(reason) => Ok(DoneStep::Refused(reason)),
            Err(_) => Ok(DoneStep::NotM4(state)),
        },
    }
}

// ───────────────────────────────── responder ──────────────────────────────────

/// R after M2 is built, waiting for M3.
pub struct ResponderAwaitFin {
    pub(super) link_id: [u8; LINK_ID_LEN],
    pub(super) version: u8,
    pub(super) th2: [u8; DIGEST_LEN],
    pub(super) sig_r: HybridSig,
    pub(super) hyb: Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>,
    pub(super) k_hs: Zeroizing<[u8; K_HS_LEN]>,
    pub(super) claim_addr: Option<[u8; ADDRESS_LEN]>,
}

impl ResponderAwaitFin {
    /// The selected version; M3 and M4 carry it.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The only length an M3 advertisement may have (§3.2 item 3).
    pub fn expected_m3_len(&self) -> usize {
        m3_len(self.version).expect("the selected version is a known one")
    }

    /// The address M1 claimed, if it made a claim; M3 must prove it (R2.3).
    pub fn claim_addr(&self) -> Option<[u8; ADDRESS_LEN]> {
        self.claim_addr
    }
}

impl std::fmt::Debug for ResponderAwaitFin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderAwaitFin")
            .field("version", &self.version)
            .field("claim_addr", &self.claim_addr)
            .finish_non_exhaustive()
    }
}

/// R1.3–R1.5, after the claim and the budget: select the version, run PQXDH,
/// attach part A if asked, sign TH2 with both keys. `my_dest` is the
/// destination the LR named: `me`'s, with the address `dest_R` of `tb` ⇒
/// otherwise `WrongLocalDestination`, before any work.
pub fn responder_respond(
    tb: &Tb,
    m1: &ParsedM1,
    accepted: VersionSet,
    me: &PrivateIdentity,
    my_dest: &Destination,
) -> Result<(ResponderAwaitFin, Vec<u8>), UpgradeError> {
    respond(tb, m1, accepted, me, my_dest, None)
}

/// [`responder_respond`] on a Link whose LR named a rendezvous address of the
/// contact pair holding `pair` (TASK-599): part A and σ_R leave sealed under
/// `HKDF(hyb ‖ pair, TH2h)`. Whoever dialled the address without the pair's
/// secret gets nothing it can check against this node's card, now or after
/// the classical layer falls. `my_dest` and `dest_R` of `tb` stay the
/// permanent delivery address: both ends take it off the wire.
pub fn responder_respond_on_pair_link(
    tb: &Tb,
    m1: &ParsedM1,
    accepted: VersionSet,
    me: &PrivateIdentity,
    my_dest: &Destination,
    pair: &[u8; PAIR_SECRET_LEN],
) -> Result<(ResponderAwaitFin, Vec<u8>), UpgradeError> {
    respond(tb, m1, accepted, me, my_dest, Some(pair))
}

fn respond(
    tb: &Tb,
    m1: &ParsedM1,
    accepted: VersionSet,
    me: &PrivateIdentity,
    my_dest: &Destination,
    pair: Option<&[u8; PAIR_SECRET_LEN]>,
) -> Result<(ResponderAwaitFin, Vec<u8>), UpgradeError> {
    if compute_destination_hash_from_name_hash(&my_dest.name_hash, &me.hash()) != tb.dest_r() {
        return Err(UpgradeError::WrongLocalDestination);
    }
    let version = select_version(m1.supported, accepted)?;
    let ctx = upgrade_context(tb, &m1.raw);
    let (hyb, response) = pqxdh::responder_complete(&m1.bundle, &ctx).map_err(from_pqxdh)?;
    let part_a = m1.wants_part_a().then(|| PqBundlePartA::build(me, my_dest));
    let mut flags = 0;
    if part_a.is_some() {
        flags |= M2_FLAG_PART_A_ATTACHED;
    }
    if pair.is_some() {
        flags |= M2_FLAG_SEALED;
    }
    let mut m2 = encode_m2_unsigned(version, &response, flags, part_a.as_ref());
    let th2 = th2_of(&ctx, &m2);
    let sig_r = sign_responder(me, &th2);
    sig_r.write_to(&mut m2);
    if let Some(pair) = pair {
        seal_m2_tail(&tb.link_id(), &ctx, &mut m2, &hyb, pair);
    }
    let k_hs = derive_k_hs(&hyb, &th2);
    Ok((
        ResponderAwaitFin {
            link_id: tb.link_id(),
            version,
            th2,
            sig_r,
            hyb,
            k_hs,
            claim_addr: m1.claim.as_ref().map(|c| c.addr),
        },
        m2,
    ))
}

/// R2: open and check M3, derive `base'`, build M4. The caller switches the
/// Link key after the PRF of M3 and before sending M4 (§5.3 item 3).
pub fn responder_on_m3(
    state: ResponderAwaitFin,
    m3: &[u8],
    base_classic: &[u8; LINK_SESSION_BASE_LEN],
) -> Result<(UpgradeOutcome, Vec<u8>), UpgradeError> {
    let opened = open_m3(m3, &state.link_id, state.version, &state.k_hs)?;

    // R2.2: the initiator's address from its own keys and name.
    let part_a = PqBundlePartA::from_bytes(&opened.part_a_bytes)
        .map_err(|_| CodecError::Malformed { what: "M3 part A" })?;
    let identity = PublicIdentity::from_core_and_mldsa(&opened.core, &part_a.mldsa_public)
        .map_err(|_| CodecError::Malformed {
            what: "M3 identity",
        })?;
    let addr_i = compute_destination_hash_from_name_hash(&part_a.name_hash, &identity.hash());

    // R2.3: a claim binds the address.
    if state.claim_addr.is_some_and(|claimed| claimed != addr_i) {
        return Err(UpgradeError::ClaimMismatch);
    }

    // R2.4: both halves of σ_I over TH3.
    let th3 = th3_of(
        &state.th2,
        &state.sig_r,
        opened.flags3,
        &opened.core,
        &opened.part_a_bytes,
    );
    if !verify_hybrid(&identity, LABEL_INITIATOR, &th3, &opened.sig) {
        return Err(UpgradeError::BadInitiatorSig);
    }

    // R2.5: TH4, base', M4.
    let th4 = th4_of(&th3, &opened.sig);
    let base = derive_link_base(&state.hyb, base_classic, &th4);
    Ok((
        UpgradeOutcome {
            base,
            peer: VerifiedPeer {
                address: addr_i,
                identity,
            },
        },
        encode_m4(state.version),
    ))
}
