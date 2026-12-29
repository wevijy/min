// SPDX-License-Identifier: Apache-2.0
//! The commands the caller (CLI or FFI) sends to `node_loop`, and the store
//! key one of them carries (`Dek`). Moved out of `events.rs` verbatim
//! (TASK-322), which re-exports them.

use super::*;

/// The store key as the app hands it to the node: zeroized on drop and
/// kept out of `Debug`, since [`NodeCommand`] derives it.
#[derive(Clone)]
pub struct Dek(zeroize::Zeroizing<[u8; 32]>);

impl Dek {
    /// The key bytes, for the store that opens with them.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Dek {
    fn from(bytes: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for Dek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dek(<redacted>)")
    }
}

/// 32 secret bytes a command carries: zeroized on drop and kept out of
/// `Debug`, like [`Dek`].
#[derive(Clone)]
pub struct SecretBytes(zeroize::Zeroizing<[u8; 32]>);

impl SecretBytes {
    /// The bytes, for the one that stores them.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for SecretBytes {
    fn from(bytes: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// Commands coming into `node_loop` from the FFI caller over an `mpsc` channel.
/// Mirrors `NodeEvent` in the other direction. In CLI mode the receiver is `None`.
#[derive(Debug, Clone)]
pub enum NodeCommand {
    /// Send an LXMF message. `send_id` is unique within one instance of
    /// `NodeApi` and is used to correlate `SendReceipt`.
    SendLxmf {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The recipient's LXMF delivery address.
        recipient_hash: [u8; ADDRESS_LEN],
        /// LXMF title bytes.
        title: Vec<u8>,
        /// LXMF content bytes.
        content: Vec<u8>,
        /// MSGR-EPHEMERAL (E1b): TTL in seconds. `None` = does not expire;
        /// `Some(s)` → `outbox.expires_at_ms = created_at_ms + s*1000`
        /// (from-send, own copy). Set per chat in the UI (E1b-UI).
        ttl_secs: Option<u32>,
        /// MSGR-REPLY R2: quote snippet → LXMF wire `fields[0xFD]
        /// ["min:reply"]` (capped in the codec). `None` = an ordinary message.
        reply_quote: Option<String>,
        /// TASK-433: the 1:1 message this one replies to → `min:reply_t` /
        /// `min:reply_r`. `None` for a channel or group post.
        reply_to: Option<min_lxmf::ReplyTarget>,
        /// MSGR-ATTACH R4b: image `(type, bytes)` →
        /// `fields[0x06]`. A small one (fits in the MDU) goes as
        /// opportunistic; a large one → Resource-over-Link (R4b-integ).
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE R4b: files `[(filename, bytes), …]` →
        /// `fields[0x05]`.
        files: Vec<(String, Vec<u8>)>,
        /// MSGR-CHANNEL C-S1: `Some(roster_id_hex)` — this SendLxmf
        /// is one fan-out copy of a channel post (one per member).
        /// Goes into LXMF `fields[0xFD]["min:channel"]` = roster_id_hex.
        /// The receiver checks roster_id, validates sender == owner and
        /// emits `ChannelPostReceived` instead of `LxmfReceived` (C-S2).
        /// `None` = an ordinary direct LXMF.
        channel_id_hex: Option<String>,
        /// MSGR-GROUP G-S1: `Some(hex)` — group-policy member→owner relay
        /// (a member sends its post to the owner with rel_from=me; the owner
        /// re-fans it to the others). Paired with `channel_id_hex` (without `min:channel`
        /// rel_from is ignored on receipt). `None` for direct posts.
        rel_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B4: send an edit-meta-msg to the peer (`target_ts` ⇒ wire ts of
    /// our outbox row; the recipient applies it to its inbox via the B3
    /// dispatcher). In parallel we set edit_content+edit_at_ms on our outbox
    /// (our own copy). `send_id` correlates with SendReceipt.
    SendEdit {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The peer to send the edit to.
        recipient_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of our message being edited, Unix seconds.
        target_ts_f64: f64,
        /// The replacement text.
        new_content: String,
    },
    /// TASK-417: delete one message of the chat with `peer_hash`, ours or
    /// the peer's. It is erased here at once (`Store::erase_direct`; a send
    /// still queued is dropped). `for_everyone` also asks the peer to erase
    /// its copy: a signed meta LXMF under the pair, kept in the outbox until
    /// delivered. A message that never left the device needs no request.
    DeleteMessage {
        /// The peer of the chat.
        peer_hash: [u8; ADDRESS_LEN],
        /// Which message.
        target: min_store::erase::ChatMessage,
        /// Ask the peer to delete it too.
        for_everyone: bool,
    },
    /// SEC-9: APPLOCK lock → zero `Store.dek` in the live `node_loop`.
    /// The reactive path (`handle_incoming_data → inbox_insert`) afterwards
    /// gets `Err(Locked)` and warn+drop — higher-layer LXMF stamps /
    /// propagation re-pull restore it.
    DekLock,
    /// SEC-9: APPLOCK unlock → restore `Store.dek` after a successful
    /// PIN/biometrics. The caller (Kotlin `AppContainer.unlock`) passes the DEK
    /// re-unsealed from the Keystore.
    DekUnlock {
        /// The store key unsealed from the Keystore.
        dek: Dek,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool): the 'Background delivery' privacy toggle.
    /// `true` ⇒ incoming traffic under a locked DEK accumulates in the sealed spool and
    /// arrives on unlock; `false` ⇒ the old hard lock (warn+drop, zero
    /// in-flight buffer on disk). The source of truth is the Android prefs
    /// (`KEY_BACKGROUND_DELIVERY`), re-pushed on every node start and on
    /// each toggle change. The node_loop default is ON; the real read-side effect
    /// only applies under a locked DEK (background), and by then Android has already passed the
    /// value. Intercepted in `node_loop` (mutates the loop-local
    /// `background_delivery`), NOT in `handle_command`. See
    /// `crate::spool` (module doc).
    SetBackgroundDelivery {
        /// `true` spools incoming traffic while the DEK is locked.
        enabled: bool,
    },
    /// MSGR-DELIVERY (SIM-FIND-8): mirror of [`Self::SetBackgroundDelivery`] for
    /// OUTGOING. `true` ⇒ the delivery tick also flushes the queue while the
    /// app is backgrounded: it re-sends the stored MLS ciphertext, the device DEK is
    /// not needed for it. `false` ⇒ retries wait for the app to return (the message
    /// stays 'in transit', the queue TTL does not tick in vain — expiry is also
    /// deferred, so as not to declare 'not delivered' without a last attempt).
    /// The source of truth is the Android prefs, re-pushed on start and on change.
    /// Intercepted in `node_loop`, NOT in `handle_command`.
    SetBackgroundResend {
        /// `true` lets the delivery tick resend while the app is backgrounded.
        enabled: bool,
    },
    /// TASK-332: the device's file limits (`crate::file_policy`). Android
    /// holds them in its prefs and pushes them on start and on change, as
    /// it does the background toggles. Intercepted in `node_loop`.
    SetFileLimits {
        /// The limits to apply.
        limits: crate::file_policy::FileLimits,
    },
    /// TASK-929: the storage node the user chose, or `None` for none, in place
    /// of `[propagation] node_dest_hex`. The app switches it on a running node,
    /// so the choice must not wait for the next start. Intercepted in
    /// `node_loop`, which holds the config.
    SetPropagationNode {
        /// The node's propagation destination.
        node: Option<[u8; min_identity::ADDRESS_LEN]>,
    },
    /// TASK-333: the user asked for a referenced file — a tap on the
    /// download button, or "continue" on a slow one (`accept_slow`). The
    /// pull starts at the next tick, from where it stopped. Intercepted in
    /// `node_loop`.
    FileDownload {
        /// The file, as `LxmfReceived.file_id` named it.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
        /// The user accepts that it is slow.
        accept_slow: bool,
    },
    /// TASK-334: the user paused the download of a referenced file (the
    /// cross on its bubble). The pull goes back to waiting for the tap with
    /// its progress kept; a segment already in flight still lands.
    /// Intercepted in `node_loop`.
    FilePause {
        /// The file, as `LxmfReceived.file_id` named it.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
    },
    /// TASK-336: the user tapped "upload to node" on a file this node sent
    /// (the bubble's button when uploads go by hand). The upload starts at
    /// the next outbox tick. Intercepted in `node_loop`.
    FileUpload {
        /// The file, as the sent message named it.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
    },
    /// TASK-336: the user stopped the upload of a file this node sent. The
    /// recipient still pulls it from this device. Intercepted in
    /// `node_loop`.
    FileUploadCancel {
        /// The file, as the sent message named it.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
    },
    /// MSGR-DELIVERY (SIM-FIND-8): a manual retry from the UI ('Retry' on a
    /// 'not delivered' bubble). It revives the EXISTING queue row by `send_id`
    /// instead of a new send — previously the button called the ordinary `send`, so the
    /// message went the opportunistic path, silently losing the secure transport.
    /// Intercepted in `node_loop` (needs the owned Store), NOT in `handle_command`.
    ResendOutbox {
        /// The `send_id` of the queue row to revive.
        send_id: String,
    },
    /// MSGR-PROFILE: update the self status in the live announce `app_data`.
    /// Intercepted in `node_loop` (mirror of [`Self::SetBackgroundDelivery`]) —
    /// mutates the loop-local `profile_status` and rebuilds `announce_app_data`
    /// (`profile::encode(name, status)`); the next announce tick carries the new
    /// status. NOT in `handle_command`. The source of truth is the Android `ProfileStore`;
    /// pushed after node start and when the status is edited.
    SetProfileStatus {
        /// The new status text.
        status: String,
    },
    /// `TRANSPORT-BATTERY-AWARE`: push a fresh Android battery + connectivity
    /// reading into the gentle-relay gate (`min_node::power::PowerState`),
    /// with the user's relay conditions (TASK-435) — the gate's whole input
    /// in one push, so the conditions can never be newer than the reading.
    /// Source: `BatteryManager` + `ConnectivityManager`. Android re-pushes
    /// periodically (see the FFI/Kotlin call site) — a silent channel is what
    /// makes the reading go stale, per `min_node::power`'s fail-closed
    /// design; this command carries no "unknown" variant, only fresh
    /// readings. Intercepted in `node_loop` (mirror `SetBackgroundDelivery`):
    /// mutates loop-local `state.power_state`.
    SetPowerState {
        /// Battery and network, as read.
        reading: crate::power::BatteryReading,
        /// The user's relay conditions.
        prefs: crate::power::RelayPrefs,
    },
    /// A-S4c2: explicitly initiate a PQXDH→MLS handshake to a peer. A separate
    /// command, not the only entry point: the 1-1 body brings up the session itself
    /// (PQ-BODY-1 P1b); this is a manual/service trigger.
    /// HIT (path known) → direct-Link initiator → BUNDLE_REQUEST over the
    /// Link. Idempotent both ways: a repeat while Pending is a no-op, and while
    /// Established it is also a no-op (an early `return`, with no rekey and no event).
    /// Rotate is opened ONLY by an incoming BUNDLE_REQUEST on an Established
    /// entry; this command cannot trigger it. To force a rebuild of the
    /// session, `ResetRatchet` is needed and then a repeat call.
    /// MISS (path unknown) → PathRequest + `pending_secure_establish`,
    /// resumed by `AnnounceReceived` (not `Failed{no path}`).
    EstablishSecureSession {
        /// The peer's LXMF delivery address.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// S6-A4c: initiate a pre-Link **PQ transport handshake** to a peer
    /// (X25519 + ML-KEM-1024 hybrid Link session key, fragmented on the
    /// wire). Orthogonal to [`NodeCommand::EstablishSecureSession`] (that one is
    /// in-tunnel PQXDH→MLS; advisor P1-B: they protect DIFFERENT things). `responder_pub64`
    /// = the peer's long-term `x25519‖ed25519` (resolved from the path table/announce);
    /// needed to verify the Ed25519 LinkProof signature. Hard-cutover suite tag `0x02`.
    /// `responder_mldsa_pub` (S8c-6) = the peer's bound ML-DSA-65 pub (1952B), baked
    /// into its dest_hash via S8c; `Some(_)` ⇒ the initiator verifies the ML-DSA signature
    /// of the LP against it (anti PQ-theatre).
    ///
    /// **`LINK-PQ-UPGRADE` §10 (Q2):** the responder side of this handshake is
    /// disabled in the node (`PqDispatch::ResponderDisabled`, counted as
    /// `pq_link_responder_disabled`), so the command no longer establishes a
    /// Link; the code is kept for tests until its removal.
    ///
    /// **`PKT-F4` (decision 2026-07-31): this command has no production callers
    /// and none are planned for v1.** The only sender is `tests/
    /// pq_link_2node_e2e.rs`; there is no command in FFI or Android, and the auto path builds
    /// a classical Link. It is kept as an opt-in path for measurements and as the
    /// only producer of the `responder_mldsa_sig` field in the LinkProof wire format.
    /// Before calling it from the product, read
    /// `docs/memo-pq-link-unwired.md` §3(a): it still needs a pre-auth relay of
    /// fragments (a wire-format change), the return path by `hs_id`, the binding to
    /// `ratchet_registry`, and the degradation policy.
    InitiatePqLink {
        /// The peer to handshake with.
        dest_hash: [u8; ADDRESS_LEN],
        /// The peer's long-term X25519 ‖ Ed25519 public keys.
        responder_pub64: [u8; 64],
        /// The peer's bound ML-DSA-65 public key, when known.
        responder_mldsa_pub: Option<Box<[u8; min_identity::ML_DSA_65_PUB_LEN]>>,
    },
    /// `LINK-PQ-UPGRADE` §9: raise a classical Link to the destination
    /// `dest_hash` (`lxmf.propagation` or `lxmf.delivery`, as `leg` says) and
    /// upgrade it in place. The outcome is
    /// `LinkPqUpgraded` (with `LinkEstablished`) or `LinkPqUpgradeFailed`;
    /// what the Link then carries is the caller's (commit 3). `leg` names the
    /// destination this node acts for, and with it whether M1 carries a peer
    /// claim.
    OpenPqLink {
        /// The destination to raise the Link to.
        dest_hash: [u8; ADDRESS_LEN],
        /// Which destination this node acts for, and which of the peer's it reaches.
        leg: crate::link::pq::PqLeg,
    },
    /// `PROP-PEER-PQ-CHANNEL`: hand `body` to the peer at `dest_hash` over a
    /// post-quantum session, establishing one if there is none
    /// (design `PROP-PEER-SYNC`). Fail-closed: the bytes leave this
    /// node only over an upgraded Link, and a failed upgrade drops them.
    ///
    /// The body is opaque here — what the Link carries is the caller's. The
    /// sync driver (`PROP-PEER-SYNC-DRIVER`) will call the boundary from
    /// inside the loop; this command is the same call from outside it, and
    /// today its only sender is `tests/link_pq_upgrade.rs`.
    SendToPeer {
        /// The peer to hand `body` to.
        dest_hash: [u8; ADDRESS_LEN],
        /// Opaque bytes for the upgraded Link.
        body: Vec<u8>,
    },
    /// ANNOUNCE-A3b: fetch the peer's PQ bundle — bring up a classical Link to
    /// `dest_hash`, request the bundle and, if it matches the address, bind the
    /// PQ keys to the peer's record (`min_node::pq_bundle_session`).
    ///
    /// An explicit command, not an auto-trigger: lazy fetching 'no PQ key ⇒
    /// request it on send' is A4. Until then the only caller is the
    /// tests, and this is deliberate (A3b verifies the mechanism; wiring comes in a separate
    /// slice). A repeat call while a fetch is already running is a no-op.
    /// A peer without known core keys ⇒ `PqBundleFailed{reason}`.
    RequestPqBundle {
        /// The peer whose bundle to fetch.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// FT-1: proactive bootstrap of the identity exchange when a contact is added
    /// via QR (the QR carries only dest_hash, no public key). It does two things:
    /// (1) an immediate self-announce — so the peer (the QR owner) learns our
    /// public identity and can verify us on incoming traffic (SEC-5 verify);
    /// (2) a PathRequest to `dest_hash` — so we learn the peer's path/identity
    /// (the peer answers with a self-announce, see the own-dest PathRequest handler).
    /// Without the bootstrap, the first message to a QR contact is parked as a MISS until the
    /// next periodic announce tick (or forever, if the tick is out of phase).
    /// Idempotent; lightweight (does NOT bring up a Link).
    ResolveContact {
        /// The contact's LXMF delivery address, from the QR.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// Contact-delete S2: hard wipe of all per-peer 1:1 state.
    /// node_loop orchestrates: `store.forget_contact(peer_hash)` (inbox/
    /// outbox/known_destinations + proof_index cascade) + `path_table.
    /// remove(peer_hash)` (in-memory path metadata) + `ratchet_registry.
    /// remove(peer_hash)` (running Pending/Established session + link
    /// mapping). `mls_state` is NOT touched (separate ResetRatchet action).
    /// `nonce_journal` is NOT touched (global replay protection). Idempotent.
    /// The Android `ContactStore` (alias/QR/verified) is wiped on the UI side.
    ForgetContact {
        /// The peer whose state to wipe.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// TASK-593: the contact `peer_hash` is blocked: the pair's meeting
    /// secret is erased, so the contact no longer finds this node on the
    /// pair's addresses, in its mailbox or next to it. Messages and the
    /// contact's row stay; unblocking brings no secret back — the contact is
    /// added again by a card. Idempotent.
    BlockContact {
        /// The contact to block.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// TASK-581: the request of `peer_hash` (`NodeEvent::ContactRequest`) is
    /// accepted: it is an ordinary contact from now on, and its files follow
    /// the download policy. Idempotent; declining is `ForgetContact`,
    /// blocking `BlockContact`.
    AcceptContactRequest {
        /// Who asked.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// TASK-598: the contact pair with `peer_hash` got its rendezvous secret. The node stores it and from
    /// now on listens for that contact on the pair's addresses and looks for
    /// it there. Replaces a previous secret of the pair. Erased by
    /// `ForgetContact`.
    SetRendezvousSecret {
        /// The contact's identity address (`lxmf.delivery`).
        peer_hash: [u8; ADDRESS_LEN],
        /// The secret both sides hold.
        secret: SecretBytes,
    },
    /// TASK-595: [`NodeCommand::SetRendezvousSecret`] for a secret taken
    /// from a contact card. Everyone who saw the card knows it, so the pair
    /// replaces it with a secret of its own on its first Link.
    SetRendezvousSecretFromCard {
        /// The contact's identity address (`lxmf.delivery`).
        peer_hash: [u8; ADDRESS_LEN],
        /// The secret the card carried.
        secret: SecretBytes,
    },
    /// TASK-595: an own contact card carrying `secret` was handed out. The node stores the secret
    /// and listens for the card's first holder on the addresses derived
    /// from it; the first contact proved there takes the secret as the
    /// pair's and the card is spent.
    AddCardSecret {
        /// The secret the card carries.
        secret: SecretBytes,
    },
    /// TASK-871: this device's clock was set, `by_secs` ahead (back, when
    /// negative): the contacts are sought by their own clocks still, and
    /// answered by the old one until they hear of the new.
    OwnClockSet {
        /// By how much the clock moved, seconds.
        by_secs: i64,
    },
    /// TASK-657: «Быть видимым»: open a window of `minutes` (up to 60; `0`
    /// for the default, 10) in
    /// which the direct neighbours see a short code under a temporary
    /// address (`node::visible`). An open window is replaced by a new one.
    BeVisible {
        /// How long the window lasts.
        minutes: u32,
    },
    /// TASK-657: close the window now («Выключить раньше»).
    StopVisible,
    /// TASK-402: this node's full profile photo (JPEG or WebP, at most
    /// `min_lxmf::MAX_PHOTO_BYTES`), or `None` when the person removed it.
    /// Contacts of a pair are told its version with the profile and pull
    /// it themselves (`node::photo`). The app pushes it at start and when
    /// the photo changes.
    SetProfilePhoto {
        /// The photo's bytes.
        photo: Option<Vec<u8>>,
        /// TASK-830: the large photo of the same square (at most
        /// `min_lxmf::MAX_LARGE_PHOTO_BYTES`), served only when a contact
        /// asks for it; `None` when there is none.
        large: Option<Vec<u8>>,
    },
    /// TASK-830: a person tapped `peer_hash`'s avatar: pull its large photo,
    /// of the version whose full photo the app holds, over the pair's Link.
    /// It arrives as `NodeEvent::ContactPhotoLarge`; without an answer the
    /// app keeps the full photo.
    WantContactPhotoLarge {
        /// The contact.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// TASK-402: the app holds the version `hash` of `peer_hash`'s photo,
    /// so the node does not pull it again. Pushed at start per contact.
    ContactPhotoHeld {
        /// The contact.
        peer_hash: [u8; ADDRESS_LEN],
        /// The first 16 bytes of the held photo's SHA-256.
        hash: [u8; min_lxmf::PHOTO_HASH_LEN],
    },
    /// TASK-595: `secret` is the secret of the public contact card from now
    /// on: every holder proved on its addresses becomes a contact, until
    /// the card is revoked ([`NodeCommand::RevokeCardSecret`]). A public
    /// card held before is revoked.
    SetPublicCardSecret {
        /// The secret the card carries.
        secret: SecretBytes,
    },
    /// TASK-595: revoke an own card, a one-shot one nobody has used or the
    /// public one: its addresses are no longer answered.
    RevokeCardSecret {
        /// The secret the card carries.
        secret: SecretBytes,
    },
    /// A-S1 S4a: reset the persisted MLS state for a peer — deletes the row
    /// `mls_state` by `peer_credential_pk` (= the key from `SessionDesyncDetected`).
    /// Idempotent: no row → silent ok. **Does NOT initiate** a new handshake
    /// automatically (the advisor-sanctioned simplicity rule); the UI will call
    /// `EstablishSecureSession` separately if a fresh BUNDLE_REQUEST is needed.
    /// `locked` Store → silent log + drop (mirror of DekLock semantics).
    ResetRatchet {
        /// Key of the `mls_state` row to delete.
        peer_credential_pk: Vec<u8>,
    },
    /// A-S4c2 strict-explicit: send an LXMF over an Established secure
    /// session (MLS app message). If there is no Established session to
    /// `recipient_hash` ⇒ `SendStatus::Failed { reason: NoSecureSession }`
    /// (NOT a silent fallback to a clear SendLxmf — fail-closed). Auto-routing
    /// lives not here but in `SendLxmf`: PQ-BODY-1 P1b intercepts the 1-1 body
    /// in `node_loop` and brings up the session itself; this command is the path on top of an
    /// already Established session.
    /// **PQ-BODY-1 P1a:** full 1-1 body parity with `SendLxmf` (title/ttl/
    /// reply/image/files) — the secure path builds the same LXMF wire and sends
    /// `encrypt_app` over the Link. **`PKT-F12-mtu-policy`:** a body that does not fit
    /// in a single Link packet goes as a Resource over THE SAME
    /// secure Link — with the same MLS ciphertext, without downgrading the crypto class and
    /// WITHOUT a silent opportunistic fallback (fail-closed holds). The honest `Failed` is
    /// kept for bodies above the Resource ceiling (`MAX_EFFICIENT_SIZE`). `channel_id_hex`/
    /// `rel_from_hex` are NOT supported here — channels are a separate namespace and
    /// remain opportunistic (`SendLxmf`).
    SendLxmfSecure {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The recipient's LXMF delivery address.
        recipient_hash: [u8; ADDRESS_LEN],
        /// LXMF title bytes.
        title: Vec<u8>,
        /// LXMF content bytes.
        content: Vec<u8>,
        /// MSGR-EPHEMERAL: TTL in seconds (own-copy expiry), mirror of `SendLxmf`.
        ttl_secs: Option<u32>,
        /// MSGR-REPLY: quote snippet → LXMF `fields[0xFD]["min:reply"]`.
        reply_quote: Option<String>,
        /// TASK-433: the message this one replies to.
        reply_to: Option<min_lxmf::ReplyTarget>,
        /// MSGR-ATTACH: image `(type, bytes)`. A small one → single
        /// Link packet; a large one → `Failed` (carry).
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE: files `[(filename, bytes), …]`.
        files: Vec<(String, Vec<u8>)>,
    },
    /// TASK-332: send a file this device
    /// imported (`files` row) by reference. The message carries `min:file`;
    /// the recipient pulls the sealed content. Routed like a 1-1 `SendLxmf`
    /// (secure, queued, fail-closed). Refused with `Failed` when the file
    /// is not imported or is over this device's send limit.
    SendFile {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The recipient's LXMF delivery address.
        recipient_hash: [u8; ADDRESS_LEN],
        /// Caption; empty for none.
        content: Vec<u8>,
        /// MSGR-EPHEMERAL: TTL in seconds (own-copy expiry).
        ttl_secs: Option<u32>,
        /// MSGR-REPLY: quote snippet.
        reply_quote: Option<String>,
        /// TASK-433: the message this one replies to.
        reply_to: Option<min_lxmf::ReplyTarget>,
        /// The imported file.
        file_id: [u8; min_lxmf::FILE_REF_ID_LEN],
    },
    /// TASK-332: send a recorded voice note inline, marked `min:voice`. The
    /// kind is stated by the recorder, never guessed from the name. Refused
    /// with `Failed` over the inline cap.
    SendVoice {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The recipient's LXMF delivery address.
        recipient_hash: [u8; ADDRESS_LEN],
        /// MSGR-EPHEMERAL: TTL in seconds (own-copy expiry).
        ttl_secs: Option<u32>,
        /// MSGR-REPLY: quote snippet.
        reply_quote: Option<String>,
        /// TASK-433: the message this one replies to.
        reply_to: Option<min_lxmf::ReplyTarget>,
        /// File name of the note.
        name: String,
        /// The encoded note.
        bytes: Vec<u8>,
    },
    /// MSGR-READ: send an empty-content LXMF read receipt to the peer.
    /// `read_to_f64` = MAX(lxmf_timestamp_f64) of the incoming from `peer_hash`
    /// (UI-driven via `inbox_max_lxmf_timestamp`). HIT-only — if there is
    /// no path, the receipt is silently dropped (we do not push it into propagation:
    /// the volatile cursor goes stale faster than delivery).
    SendReadReceipt {
        /// The peer to send the receipt to.
        peer_hash: [u8; ADDRESS_LEN],
        /// The read cursor: an LXMF wire timestamp, Unix seconds.
        read_to_f64: f64,
    },
    /// TASK-426: the user started the peer's voice note with this LXMF
    /// stamp; tell the peer it was heard (`min:heard`). Owed until the
    /// peer's next announce, as [`Self::SendReadReceipt`] (TASK-418); every
    /// stamp owed to the peer goes in the same receipt. Whether to send at
    /// all (the "Read receipts" setting) is the caller's decision.
    SendHeardReceipt {
        /// The peer whose voice note was started.
        peer_hash: [u8; ADDRESS_LEN],
        /// The voice note's LXMF timestamp, Unix seconds.
        voice_ts_f64: f64,
    },
    /// MSGR-REACT: send an emoji reaction to the peer (an empty-content LXMF
    /// meta-msg with `fields[0xFD]={"min:react_t": ts, "min:react_e":
    /// emoji}`). `target_ts_f64` identifies the message by its
    /// lxmf_timestamp_f64. `emoji=""` ⇒ wire-unreact (clear). HIT-only
    /// like SendReadReceipt — reactions are volatile, so they do not go to propagation.
    /// **Local echo** (advisor #2): before the wire send, the dispatcher applies the
    /// reaction to the local store (side=Mine), so the UX updates at once without
    /// waiting for the delivery loop.
    SendReaction {
        /// The peer to send the reaction to.
        peer_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of the reacted message, Unix seconds.
        target_ts_f64: f64,
        /// The reaction; an empty string clears it.
        emoji: String,
    },
    /// MSGR-TYPING (meta-LXMF): ping the peer with a typing marker. The send-side debounce
    /// (≥5s between sends) is done on the Android side; here it is fire-and-
    /// forget HIT-only — typing is volatile, we do not push it into propagation.
    /// The receiver shows an 8s indicator on receipt.
    SendTyping {
        /// The peer to notify.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// SCRSEC-2 A (screen policy): send the peer the current policy A
    /// (`min:noss=<no_screenshot>`). HIT-only opportunistic (volatile sync,
    /// not pushed into propagation; a path miss → silent drop). Sent
    /// on opening the chat and when the A toggle flips.
    SendScreenPolicy {
        /// The peer to send the policy to.
        peer_hash: [u8; ADDRESS_LEN],
        /// `true` asks the peer not to allow screenshots of this chat.
        no_screenshot: bool,
        /// FWD-POLICY (item 15): rides in the same packet as `no_screenshot`
        /// — the chat policy is one, and two packets per chat open would be
        /// a cost for nothing.
        no_forward: bool,
    },
    /// SCRSEC-2 notification: tell the peer 'I took a screenshot'
    /// (`min:ss_taken=true`). HIT-only opportunistic (mirror SendTyping).
    SendScreenshotTaken {
        /// The peer to notify.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// MSGR-PROFILE (item 16): send the peer our micro avatar
    /// (`min:avatar`). TASK-619: a contact of a pair gets it inside the
    /// pair's session once its Link is up (the latest one waits; an open
    /// request gets none); anyone else HIT-only opportunistic. The avatar
    /// is volatile (we send it again on the next chat open), so there is no point
    /// pushing it into propagation. A value longer than `min_lxmf::MAX_AVATAR_BYTES` is not
    /// a case we handle: the sending side must stay within the limit itself.
    SendAvatar {
        /// The peer to send the avatar to.
        peer_hash: [u8; ADDRESS_LEN],
        /// The avatar image bytes.
        avatar: Vec<u8>,
    },
    /// TASK-361: ask the peer for a pair bug report (`min:diag_pair`).
    /// HIT-only opportunistic, like all 1-1 meta: a path miss is a silent
    /// drop, and the asker can ask again.
    SendDiagPair {
        /// The peer asked.
        peer_hash: [u8; ADDRESS_LEN],
        /// The pair code.
        code: [u8; min_lxmf::DIAG_PAIR_CODE_LEN],
    },
    /// GROUP-leave-wire: send the owner a signal 'I am leaving roster R'.
    /// The caller (Android) has already done `roster_delete(R)` locally — node.rs
    /// here ONLY builds the meta-LXMF and broadcasts it, with no self-mutation.
    /// HIT-only (mirror of SendReadReceipt) — volatile membership sync, we do not
    /// push it into propagation; a path miss → silent drop.
    SendRosterLeave {
        /// LXMF address of the roster owner.
        owner_hash: [u8; ADDRESS_LEN],
        /// Hex id of the roster we leave.
        roster_id_hex: String,
    },
    /// `ONBOARD-3` join-wire: the one who joined via a link asks the owner to add
    /// them to roster R. The caller (`NodeApi::roster_accept`) has already done
    /// `roster_join(R)` locally; here it is only the wire.
    ///
    /// The node takes the owner's address and public key from ITS OWN roster row,
    /// not from `path_table`: the owner's key arrived together with the
    /// link, and gating on the path would take away the only chance to join from
    /// whoever has just scanned the link (`broadcast` does not require a path).
    /// The same reasoning applies to the fan-out of `SendRosterRemove`.
    SendRosterJoin {
        /// Hex id of the roster to join.
        roster_id_hex: String,
        /// The owner's signature from the invite blob, [`min_lxmf::ROSTER_JOIN_SIG_LEN`]
        /// bytes. A `Vec`, not an array: the command crosses the FFI boundary.
        invite_sig: Vec<u8>,
    },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: owner pushes the signed
    /// invite blob of roster `roster_id_hex` straight to a known contact
    /// `target_dest_hash`, bypassing the out-of-band QR/share. The caller's
    /// store is NOT mutated: membership appears only after the target accepts
    /// and its `SendRosterJoin` round-trips back (the same path as joining
    /// via a link).
    ///
    /// Owner-only, enforced by the node handler. The blob carries the roster
    /// name and policy, so it travels ONLY inside an established secure-MLS
    /// session (`PQ-BODY-1`), never over the opportunistic envelope. Outcome
    /// is reported as [`NodeEvent::SendReceipt`] under `send_id`: `Sending`
    /// once the frame is on the Link, `Failed` when the caller is not the
    /// owner, no secure session is up yet (session establishment is started
    /// then, so a retry can succeed), or the session's Link is down.
    SendRosterInvite {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The contact to invite.
        target_dest_hash: [u8; ADDRESS_LEN],
        /// Hex id of the roster.
        roster_id_hex: String,
    },
    /// GROUP-remove-wire: the owner sends a signal 'member M was removed from
    /// roster R'. The caller (Android) has already done `roster_remove_member`
    /// locally. There are two notifications and they are independent: to the removed
    /// member (HIT-only, via `path_table`) and a fan-out to the remaining members
    /// via `roster_list_members` (`ROSTER-REMOVE-NO-FANOUT` is closed).
    SendRosterRemove {
        /// LXMF address of the removed member.
        member_hash: [u8; ADDRESS_LEN],
        /// Hex id of the roster.
        roster_id_hex: String,
        /// Hex identity of the removed member, as the roster stores it.
        member_identity_hex: String,
    },
    /// GROUP-FS F4: create an MLS group with ourselves as owner. `name` is a
    /// UI label (NOT a wire field; for now it is stored only in the UI/roster layer
    /// via F11). `initial_members` are the LXMF dest hashes of the invitees;
    /// node_loop generates a pending invite with TTL=1h for each and sends
    /// `min:kp_req` opportunistic HIT-only. No `name` validation — the UI
    /// takes care of non-empty. CAS-persist into `mls_groups`. On success it
    /// emits `GroupCreated{group_id, members=[me]}`.
    CreateGroup {
        /// UI label; not sent on the wire.
        name: String,
        /// LXMF addresses of the invitees.
        initial_members: Vec<[u8; ADDRESS_LEN]>,
    },
    /// GROUP-FS F5: send an application message to the group. node_loop
    /// does the MLS encrypt → fan-out with one LXMF per known
    /// member except ourselves (HIT-only opportunistic, mirror of SendTyping).
    /// A path miss to a specific member = silent drop (epoch desync does not
    /// hurt; a member who sees the next Commit will trigger the
    /// pathfinder itself). `send_id` correlates with SendReceipt for the UI
    /// progress (Sending → Delivered on the first successful wire-out;
    /// per-member ack — F6).
    SendGroupMessage {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The group to send to.
        group_id: Vec<u8>,
        /// The message bytes before encryption.
        plaintext: Vec<u8>,
    },
    /// GROUP-FS F6 S2: add a new member to an existing MLS group.
    /// The caller (UI) has already checked the policy (owner/admin role); node_loop
    /// registers a pending invite (TTL 1h) and sends `min:kp_req` to
    /// `member_dest_hash` opportunistic HIT-only (mirror F4 CreateGroup
    /// invite path). On the incoming kp_resp — `add_member` + Welcome to the
    /// new member + Commit fan-out to the existing members (HIT-only). UI
    /// progress via `GroupMemberAdded` / `GroupMemberInviteFailed`.
    AddGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// LXMF address of the member to add.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F8 S1: remove a member from an existing MLS group.
    /// The target is given by its `dest_hash`; MLS removes by credential ⇒ the operation
    /// depends on `GroupRegistry.dest_hash_map`, which is filled by whoever
    /// invited (plus the owner pair — on joining, from the owner binding).
    /// node_loop does `remove_member_by_identity` → Commit fan-out HIT-only
    /// to the remaining members (mirror of the F6 S2 add path) → save_cas of the new
    /// epoch. The removed member learns of the departure itself via `apply_commit`.
    /// UI progress via `GroupMemberRemoved`, refusal via
    /// [`NodeEvent::GroupMemberRemoveFailed`] (unknown credential of the target /
    /// the target is the owner / the target is ourselves).
    RemoveGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// LXMF address of the member to remove.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F8 S2: voluntarily leave the group. node_loop does a
    /// best-effort fan-out of `min:mls_left` to each known remaining member
    /// via path_table (HIT-only opportunistic, mirror of F5), then a local
    /// drop from `GroupRegistry` + delete the row in `mls_groups`, then emits
    /// `NodeEvent::GroupLeft{group_id}`.
    ///
    /// Honest boundary: we do not send a native MLS SelfRemove —
    /// task `GROUP-SELF-REMOVE-NO-PROPOSAL` (the blocker is NOT in openmls:
    /// `leave_group`/`leave_group_via_self_remove` there are public, but
    /// `min-ratchet` has no Proposal handling at all). The fan-out is a UI
    /// hint, not a wire Commit. The remaining members see the leave via the UI hint, but
    /// the MLS epoch advances only with a later `RemoveGroupMember` from the
    /// owner.
    LeaveGroup {
        /// The group to leave.
        group_id: Vec<u8>,
    },
    /// GROUP-FS F10 S1: add `member_dest_hash` to the group's admin block list.
    /// NOT per-node-local: GROUP-ROLES S6c distributes the action as a signed
    /// `min:member_block` and reconciles copies with an LWW register. Effect:
    /// later `min:kp_req` from this dest_hash are silently dropped, and
    /// `AddGroupMember` with this dest_hash → `GroupMemberBlockedReject`.
    /// node_loop signs and sends it (`node/command.rs`, `dispatch_member_block`)
    /// → emits `GroupMemberBlocked`. For an unknown group ⇒
    /// a silent log (MVP without a BlockFailed event).
    BlockGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// The address to block.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S1: remove `member_dest_hash` from the admin block list.
    /// Mirror of [`Self::BlockGroupMember`], idempotent. node_loop emits
    /// `GroupMemberUnblocked`.
    UnblockGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// The address to unblock.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S4: generate a 32-byte QR invite token for an existing
    /// group. node_loop calls [`crate::group::session::GroupRegistry::generate_invite_token`]
    /// → emits `InviteTokenGenerated{group_id, token}`. The UI builds the QR-URL
    /// `min://invite?gid=<gid_hex>&inviter=<self_dest_hex>&token=<token_hex>`.
    /// Unknown group ⇒ silent log.
    GenerateInviteToken {
        /// The group to invite to.
        group_id: Vec<u8>,
    },
    /// GROUP-FS F10 S4: scanner-side accept. Sends to `inviter_dest` an
    /// LXMF with `min:qr_invite=token`. The inviter handler validates the token →
    /// triggers AddGroupMember(scanner). The scanner keeps NO state — the
    /// `GroupCreated` event (welcomed path) signals success.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key` and `group_id` are the same
    /// fields as in the QR. The key is checked against the `path_table` slot BEFORE
    /// the token is sent (otherwise it would go to whoever planted the card), and
    /// it is pinned, which `join_welcome` checks against the GroupInfo signer. `group_id`
    /// is never empty: the FFI rejects it.
    AcceptInviteByQr {
        /// LXMF address of the inviter, from the QR.
        inviter_dest_hash: [u8; ADDRESS_LEN],
        /// The inviter's Ed25519 public key, from the QR.
        inviter_key: [u8; ED25519_PUB_LEN],
        /// The group id from the QR.
        group_id: Vec<u8>,
        /// The invite token from the QR.
        token: [u8; 32],
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the user's answer to a
    /// `GroupInviteOffered` question. `accept = true` joins from the Welcome
    /// held for that sender and emits `GroupCreated`; `accept = false` drops
    /// it and releases the KeyPackage it would have spent, so that a refusal
    /// frees a pool slot exactly as joining does. Either way the sender is
    /// told nothing. No row for `sender` (expired, or already answered) ⇒
    /// silent no-op.
    AnswerGroupInvite {
        /// The `sender` of the `GroupInviteOffered` being answered.
        sender: [u8; ADDRESS_LEN],
        /// `true` joins, `false` declines.
        accept: bool,
    },
    /// GROUP-ROLES S4: an admin action changing a member's role (promote/demote).
    /// node_loop calls
    /// [`crate::group::session::GroupRegistry::change_role`] — GroupContextExtensions
    /// commit with the new role registry — emits `GroupRoleChanged` for each
    /// role that changed (a demoted co-owner takes the admins they granted with them) and
    /// sends the commit to the remaining members with a retry queue, like any
    /// other. A refusal is a warn with no event; a no-op (target already in the role)
    /// is not broadcast. `new_role` = `Role::to_u8` (0=Owner/1=Admin/2=Member).
    ChangeGroupRole {
        /// The group.
        group_id: Vec<u8>,
        /// The member whose role changes.
        target_dest_hash: [u8; ADDRESS_LEN],
        /// The new role as its wire byte: 0 Owner, 1 Admin, 2 Member.
        new_role: u8,
    },
    /// GROUP-ROLES S7: request a snapshot of the group members' roles for UI hydration.
    /// node_loop reads `role_of` for each `dests` element + `openness_of`
    /// and emits [`NodeEvent::GroupRolesSnapshot`]. Command→event (no oneshot:
    /// `NodeCommand` = `Clone`, and a `oneshot::Sender` is not `Clone`). `dests` —
    /// UI-known member dest_hashes; a group unknown to Rust ⇒ an empty snapshot.
    RequestGroupRoles {
        /// The group.
        group_id: Vec<u8>,
        /// Member addresses to report roles for.
        dests: Vec<[u8; ADDRESS_LEN]>,
    },
    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: request a snapshot of the group's admin
    /// blocklist for UI hydration. The block map in the UI is live-only and empty at
    /// process start, so after a restart the 'Unblock' item was
    /// hidden while Rust kept blocking.
    ///
    /// The reply is one [`NodeEvent::GroupMemberBlocked`] per blocked member
    /// (`inserted = false`: state unchanged, this is hydration), NOT a separate
    /// snapshot event. The reason is stated directly:
    /// a new `NodeEvent` variant would break the exhaustive `match` in `min-ffi`
    /// and `min-sim`, while the UI side already has an idempotent `GroupMemberBlocked`
    /// handler (Set semantics). A separate snapshot event is a legitimate
    /// improvement of the same pass as the FFI wiring.
    ///
    /// An unknown group ⇒ no events at all.
    RequestGroupBlocklist {
        /// The group whose blocklist to report.
        group_id: Vec<u8>,
    },
    /// `PKT-F10d` **G1**: 'fetch my mail' — a command the client never had at all.
    /// Before it, what was stored on the node left **only by push** on the
    /// recipient's announce, so delivery required the node itself to reach the
    /// recipient — exactly the coincidence whose removal the node is needed for.
    /// That is why the node is needed.
    ///
    /// No arguments: where to go is known from `propagation.node_dest_hex`, and whose
    /// mail to fetch is our own `my_lxmf_dest`. The sync progress arrives as
    /// [`NodeEvent::PropagationSyncState`], and the bodies as ordinary
    /// [`NodeEvent::LxmfReceived`].
    SyncPropagation,
    /// `CHANNEL-S1`: host a channel — announce its `min.channel`
    /// address under `key` and serve `card` (a [`crate::channel::card::sign_card`]
    /// result of the same key) over Links to it. Answered by
    /// [`NodeEvent::ChannelHosted`] or [`NodeEvent::ChannelHostRefused`];
    /// hosting lasts until the node stops.
    HostChannel {
        /// The channel's private identity; the channel is announced under it.
        key: std::sync::Arc<min_identity::PrivateIdentity>,
        /// The signed card to serve.
        card: Vec<u8>,
    },
    /// `CHANNEL-S1`: fetch and verify the card a [`NodeEvent::ChannelAnnounced`]
    /// pointed at. Answered by [`NodeEvent::ChannelCardFetched`] or
    /// [`NodeEvent::ChannelCardFailed`].
    FetchChannelCard {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// SHA-256 of the card the announce pointed to.
        card_hash: [u8; 32],
    },
    /// `CHANNEL-S2`: add a post signed by `publisher` to a channel
    /// hosted here. It is sent to nobody: readers pull it. Answered by
    /// [`NodeEvent::ChannelPostPublished`] or [`NodeEvent::ChannelPostRefused`].
    PublishChannelPost {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// The identity that signs the post; the card must name it.
        publisher: std::sync::Arc<min_identity::PrivateIdentity>,
        /// The post body before sealing.
        body: Vec<u8>,
    },
    /// `CHANNEL-S2`: pull the posts of the channel of `card` (bytes of a
    /// verified card) past `cursor`. Answered by
    /// [`NodeEvent::ChannelPostsPulled`] or [`NodeEvent::ChannelPullFailed`].
    ///
    /// `from`: `CHANNEL-S3` — the `lxmf.propagation` address of a node that
    /// archives the channel; `None` pulls from the host.
    PullChannelPosts {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Bytes of the channel's verified card.
        card: Vec<u8>,
        /// Where to resume; posts past it are pulled.
        cursor: crate::channel::post::Cursor,
        /// Archive node to pull from; `None` pulls from the host.
        from: Option<[u8; ADDRESS_LEN]>,
    },
    /// `CHANNEL-S3`: upload `post` of a channel hosted here to the
    /// archive of the propagation node `node` (its `lxmf.propagation`
    /// address), paying the stamp price the node announced. Answered by
    /// [`NodeEvent::ChannelPostArchived`] or
    /// [`NodeEvent::ChannelArchiveFailed`].
    ArchiveChannelPost {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
        /// The post envelope to upload.
        post: Vec<u8>,
    },
    /// `CHANNEL-S4`: ask the propagation node `node` (its
    /// `lxmf.propagation` address) for the cards of the channels it archives.
    /// Answered by [`NodeEvent::ChannelCatalogFetched`] or
    /// [`NodeEvent::ChannelCatalogFailed`].
    FetchChannelCatalog {
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S5`: ask the host of `card`'s private channel for
    /// its content keys as `me`, redeeming `invite` (none: a member asks
    /// again after a rotation). Answered by [`NodeEvent::ChannelJoined`] or
    /// [`NodeEvent::ChannelJoinFailed`].
    JoinChannel {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Bytes of the channel's verified card.
        card: Vec<u8>,
        /// The invite to redeem; `None` when a member asks again.
        invite: Option<Vec<u8>>,
    },
    /// `CHANNEL-S5`: remove the member whose `lxmf.delivery` address is
    /// `member` from a private channel hosted here, and rotate its key.
    /// Answered by [`NodeEvent::ChannelKeyRotated`] or
    /// [`NodeEvent::ChannelMemberRemoveFailed`].
    RemoveChannelMember {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// The member's `lxmf.delivery` address.
        member: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S8`: count the readers of a hosted channel this
    /// week. `from`: first fetch the sketch of that archive node (its
    /// `lxmf.propagation` address) and keep it in place of the last one.
    /// Answered by [`NodeEvent::ChannelReadersCounted`] or
    /// [`NodeEvent::ChannelReadersFailed`].
    CountChannelReaders {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Archive node whose sketch to fetch first; `None` counts what is held.
        from: Option<[u8; ADDRESS_LEN]>,
    },
}
