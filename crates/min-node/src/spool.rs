// SPDX-License-Identifier: Apache-2.0
//! FT-net4 bug-2/7: sealed inbound spool — codec + seal-to-self.
//!
//! When the DEK is locked (app in background), incoming LXMF is already decrypted in RAM
//! (with identity keys, not the DEK), but `inbox_insert` cannot write to the Store
//! (`Err(Locked)`). Instead of dropping it, we serialize the fields into a [`SpoolRecord`],
//! encrypt them to our own epoch 0 and put the raw bytes into `Store::spool_append`. On
//! foreground (DEK present) `drain` decrypts them and moves them to the inbox.
//!
//! TASK-170 step 6 (`plans/pq-pair-envelope.md` §7.4): the seal is the hybrid
//! offline envelope (X25519 ∧ ML-KEM-1024) to the node's own epoch 0 — the
//! identity's X25519 key and the ML-KEM key derived from its seed. It exists
//! always, locked included, and rotation never prunes it, so unlocking does
//! not depend on the rotating slots. The classical seal is gone, and rows
//! sealed with it no longer open (hard cutover, §8). The spool has no
//! forward secrecy and never had: a row lives only while the store is locked.
//!
//! Format (versioned, length-prefixed; local, NOT wire ⇒ no golden cross-check):
//! ```text
//! ver(1) | source_hash(16) | received_at(i64 BE,8) | lxmf_ts(f64 BE,8)
//!   | ttl: flag(1) [+ u32 BE]
//!   | title: opt_blob
//!   | reply_quote: opt_blob
//!   | image: opt_attach   (type:String + bytes)
//!   | file:  opt_attach   (name:String + bytes)
//!   | msg_hash: opt_blob   (16 bytes)
//!   | voice: flag(1)
//!   | file_ref: opt_blob   (the `min:file` value)
//!   | reply_to: tag(1) [+ f64 BE]   (v5; 0 none, 1 sent, 2 received)
//!   | attachments_dropped: u32 BE   (v6)
//!   | content: u32 BE len + bytes   (always last)
//! ```
//! `opt_blob` = flag(1) [+ u32 BE len + bytes]; `opt_attach` = flag(1)
//! [+ u32 BE name_len + name + u32 BE bytes_len + bytes].
//!
//! **Version:** v6 is written; it adds how many attachments the parse
//! dropped (TASK-751), so a message drained after the unlock says its
//! attachment did not come, as a live one does. v5, without it, is still
//! read, with none dropped. v5 adds the target of a reply (TASK-433), so
//! a reply that arrives while the DEK is locked keeps its reference and is
//! quoted from this device's copy on drain. v4, without it, is still read,
//! as a message that names no target: a row spooled before the upgrade
//! stays deliverable. v4 adds the voice mark
//! and the file reference (TASK-332), so a note or a referenced file that
//! arrives while the DEK is locked keeps its kind and its link on drain. The inline attachment
//! keeps a photo/file arriving while the DEK is locked from being lost on
//! drain; `msg_hash` closes the dedup of incoming messages
//! (`PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`) in exactly the most frequent case
//! on the phone: both copies of a message arrive while the app is
//! backgrounded, both get spooled, and on unlock two rows would land in the
//! chat. v1 (no attachments), v2 (no `msg_hash`) and v3 (no voice mark or
//! reference) are refused as an unsupported version (TASK-174, TASK-332).
//!
//! TASK-219: a group message a locked store refused rides the same spool as
//! a [`GroupSpoolRecord`]. Its first byte, [`SPOOL_GROUP_VER`], is none of
//! the versions above, so a row tells its kind on drain:
//! ```text
//! 0x47 | author(ADDRESS_LEN) | msg_ts_ms(i64 BE,8) | recv_ts_ms(i64 BE,8)
//!   | group_id: u32 BE len + bytes | sender_key: u32 BE len + bytes
//!   | body: u32 BE len + bytes
//! ```
//!
//! TASK-252: the state of a group a locked store refused to save rides the
//! spool too, as a [`GroupStateSpoolRecord`] under [`SPOOL_GROUP_STATE_VER`].
//! It is a journal, not an inbound row: the drain leaves it, the next save
//! that lands removes it, and the next start applies what is left:
//! ```text
//! 0x53 | epoch(u64 BE,8) | base_version(u64 BE,8) | flags(u8: bit0
//!   previous_membership, bit1 prior_unread) | group_id: u32 BE len + bytes
//!   | credential_pk: u32 BE len + bytes | blob: u32 BE len + bytes
//! ```
//!
//! TASK-253: the pre-join snapshot (the KeyPackage private halves among it)
//! is journaled the same way, as a [`PrejoinSpoolRecord`] under
//! [`SPOOL_PREJOIN_VER`]:
//! ```text
//! 0x50 | base_version(u64 BE,8) | blob: u32 BE len + bytes
//! ```
//!
//! TASK-498: a meta message that needs the DEK to apply (an edit, a
//! reaction, a channel post, a roster message) and arrived while the store
//! was locked rides the spool as a [`MetaSpoolRecord`] under
//! [`SPOOL_META_VER`]: the verified signed LXMF itself, applied by the same
//! dispatcher as a live one after the unlock. It was proved to its sender,
//! so this row is the only copy left:
//! ```text
//! 0x4D | received_at(i64 BE,8) | signed_lxmf: u32 BE len + bytes
//! ```
//!
//! TASK-620: the first contact proved on an own card while the store was
//! locked rides the spool as a [`CardAdoptSpoolRecord`] under
//! [`SPOOL_CARD_ADOPT_VER`]: the node let it in from memory, and the
//! unlock writes the adoption (`Store::card_secret_adopt`) before the rows
//! after it are drained:
//! ```text
//! 0x43 | received_at(i64 BE,8) | secret(32) | peer(ADDRESS_LEN)
//! ```

use min_crypto::file_seal::{FILE_ID_LEN, FILE_KEY_LEN};
use min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN;
use min_identity::PrivateIdentity;
use min_identity::ADDRESS_LEN;
use min_ratchet::offline_envelope::{open_offline_envelope, seal_offline_envelope};
use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
use min_ratchet::RatchetError;
use thiserror::Error;
use zeroize::Zeroizing;

/// The record version written.
const SPOOL_VER: u8 = 6;
/// TASK-751: the version before the dropped attachment count; still read.
const SPOOL_VER_NO_DROPPED: u8 = 5;
/// TASK-433: the version before the reply target; still read.
const SPOOL_VER_NO_REPLY_TO: u8 = 4;
/// TASK-433: the tags of the reply target field.
const REPLY_TO_NONE: u8 = 0;
const REPLY_TO_SENT: u8 = 1;
const REPLY_TO_RECEIVED: u8 = 2;
/// TASK-219: the tag of a group message row ('G'), apart from the LXMF
/// versions.
const SPOOL_GROUP_VER: u8 = 0x47;
/// TASK-252: the tag of a group state row ('S').
const SPOOL_GROUP_STATE_VER: u8 = 0x53;
const STATE_FLAG_PREVIOUS_MEMBERSHIP: u8 = 0b01;
const STATE_FLAG_PRIOR_UNREAD: u8 = 0b10;
/// TASK-253: the tag of a pre-join snapshot row ('P').
const SPOOL_PREJOIN_VER: u8 = 0x50;
/// TASK-498: the tag of a deferred meta message row ('M').
const SPOOL_META_VER: u8 = 0x4D;
/// TASK-620: the tag of a card adopted while locked ('C').
const SPOOL_CARD_ADOPT_VER: u8 = 0x43;
/// TASK-484: the tag of a file key copy ('K'); never a spool row, but kept
/// apart from the row tags all the same.
const SPOOL_FILE_KEY_VER: u8 = 0x4B;
/// TASK-542: the tag of a held send's mirror row sealed to self ('H');
/// never a spool row either.
const SPOOL_HELD_SEND_VER: u8 = 0x48;
/// TASK-552: the tag of a held inbound item's mirror row sealed to self
/// ('I'); never a spool row either.
const SPOOL_HELD_INBOUND_VER: u8 = 0x49;
/// TASK-836: the tag of an owed service message's body sealed to self
/// ('O'); never a spool row either.
const SPOOL_OWED_SERVICE_VER: u8 = 0x4F;

#[derive(Debug, Error)]
pub enum SpoolError {
    #[error("spool record truncated/bad: {0}")]
    BadRecord(&'static str),
    #[error("unsupported spool version {0}")]
    BadVersion(u8),
    #[error("spool seal failed: {0}")]
    Seal(#[source] RatchetError),
    #[error("spool decrypt failed: {0}")]
    Decrypt(#[source] RatchetError),
}

/// A snapshot of an incoming LXMF sufficient to restore `inbox_insert_full`.
/// Fields 1:1 with what `handlers.rs` writes (one atomic `inbox_insert_full`:
/// content/title/reply_quote/ttl/lxmf_timestamp + inline image/file).
#[derive(Debug, Clone, PartialEq)]
pub struct SpoolRecord {
    pub source_hash: [u8; ADDRESS_LEN],
    pub title: Option<Vec<u8>>,
    pub content: Vec<u8>,
    pub received_at: i64,
    pub ttl_secs: Option<u32>,
    pub reply_quote: Option<Vec<u8>>,
    pub lxmf_timestamp: f64,
    /// Inline picture `(mime_type, bytes)` (`lxmf.image`).
    pub image: Option<(String, Vec<u8>)>,
    /// The first inline file `(name, bytes)` (`lxmf.files.first()`).
    /// The inbox persists only one file ⇒ we spool only the first (parity).
    pub file: Option<(String, Vec<u8>)>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the incoming dedup key is
    /// `truncated_hash` of the signed LXMF wire.
    pub msg_hash: Option<[u8; min_identity::TRUNCATED_HASH_LEN]>,
    /// TASK-332: `file` is a voice note (`lxmf.voice`).
    pub voice: bool,
    /// TASK-332: the file the message refers to (`lxmf.file_ref`). Boxed:
    /// inline it would make every `SpoolEntry` the size of this variant.
    pub file_ref: Option<Box<min_lxmf::FileRef>>,
    /// TASK-433: the message this one replies to (`lxmf.reply_to`).
    pub reply_to: Option<min_lxmf::ReplyTarget>,
    /// TASK-751: how many attachments the parse dropped
    /// (`lxmf.attachments_dropped`); `0` from a v4 or v5 record.
    pub attachments_dropped: u32,
}

impl SpoolRecord {
    /// Serialize to length-prefixed bytes v6 (see the module format).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34 + self.content.len());
        out.push(SPOOL_VER);
        out.extend_from_slice(&self.source_hash);
        out.extend_from_slice(&self.received_at.to_be_bytes());
        out.extend_from_slice(&self.lxmf_timestamp.to_be_bytes());
        match self.ttl_secs {
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&t.to_be_bytes());
            }
            None => out.push(0),
        }
        put_opt_blob(&mut out, self.title.as_deref());
        put_opt_blob(&mut out, self.reply_quote.as_deref());
        put_opt_attach(&mut out, self.image.as_ref());
        put_opt_attach(&mut out, self.file.as_ref());
        put_opt_blob(&mut out, self.msg_hash.as_ref().map(|h| &h[..]));
        out.push(u8::from(self.voice));
        put_opt_blob(
            &mut out,
            self.file_ref.as_ref().map(|r| r.encode()).as_deref(),
        );
        match self.reply_to {
            None => out.push(REPLY_TO_NONE),
            Some(min_lxmf::ReplyTarget::Sent(ts)) => {
                out.push(REPLY_TO_SENT);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            Some(min_lxmf::ReplyTarget::Received(ts)) => {
                out.push(REPLY_TO_RECEIVED);
                out.extend_from_slice(&ts.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.attachments_dropped.to_be_bytes());
        // content — always, last.
        out.extend_from_slice(&(self.content.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.content);
        out
    }

    /// Parse back. Loud on any truncation/garbage (not a silent default).
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        let mut c = Cursor { buf, pos: 0 };
        let ver = c.u8()?;
        if ver != SPOOL_VER && ver != SPOOL_VER_NO_DROPPED && ver != SPOOL_VER_NO_REPLY_TO {
            return Err(SpoolError::BadVersion(ver));
        }
        let source_hash = c.address()?;
        let received_at = i64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let lxmf_timestamp = f64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let ttl_secs = if c.u8()? == 1 {
            Some(u32::from_be_bytes(c.take(4)?.try_into().unwrap()))
        } else {
            None
        };
        let title = c.opt_blob()?;
        let reply_quote = c.opt_blob()?;
        let (image, file) = (c.opt_attach()?, c.opt_attach()?);
        let msg_hash = match c.opt_blob()? {
            Some(b) => Some(
                <[u8; min_identity::TRUNCATED_HASH_LEN]>::try_from(b.as_slice())
                    .map_err(|_| SpoolError::BadRecord("msg_hash wrong width"))?,
            ),
            None => None,
        };
        let voice = match c.u8()? {
            0 => false,
            1 => true,
            _ => return Err(SpoolError::BadRecord("voice flag")),
        };
        let file_ref = match c.opt_blob()? {
            Some(b) => Some(Box::new(
                min_lxmf::FileRef::decode(&b).ok_or(SpoolError::BadRecord("file reference"))?,
            )),
            None => None,
        };
        let reply_to = if ver == SPOOL_VER_NO_REPLY_TO {
            None
        } else {
            match c.u8()? {
                REPLY_TO_NONE => None,
                REPLY_TO_SENT => Some(min_lxmf::ReplyTarget::Sent(c.f64()?)),
                REPLY_TO_RECEIVED => Some(min_lxmf::ReplyTarget::Received(c.f64()?)),
                _ => return Err(SpoolError::BadRecord("reply target tag")),
            }
        };
        let attachments_dropped = if ver == SPOOL_VER {
            u32::from_be_bytes(c.take(4)?.try_into().unwrap())
        } else {
            0
        };
        let clen = u32::from_be_bytes(c.take(4)?.try_into().unwrap()) as usize;
        let content = c.take(clen)?.to_vec();
        Ok(SpoolRecord {
            source_hash,
            title,
            content,
            received_at,
            ttl_secs,
            reply_quote,
            lxmf_timestamp,
            image,
            file,
            msg_hash,
            voice,
            file_ref,
            reply_to,
            attachments_dropped,
        })
    }
}

/// TASK-219: a group message a locked store refused — the fields of
/// `Store::group_inbox_insert`. It is decrypted already and MLS has spent
/// its key, so this row is the only copy left.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupSpoolRecord {
    pub group_id: Vec<u8>,
    pub author: [u8; ADDRESS_LEN],
    pub sender_key: Vec<u8>,
    pub msg_ts_ms: i64,
    pub recv_ts_ms: i64,
    pub body: Vec<u8>,
}

impl GroupSpoolRecord {
    /// Serialize as the group row of the module doc.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + ADDRESS_LEN
                + 16
                + 12
                + self.group_id.len()
                + self.sender_key.len()
                + self.body.len(),
        );
        out.push(SPOOL_GROUP_VER);
        out.extend_from_slice(&self.author);
        out.extend_from_slice(&self.msg_ts_ms.to_be_bytes());
        out.extend_from_slice(&self.recv_ts_ms.to_be_bytes());
        for field in [&self.group_id, &self.sender_key, &self.body] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    /// Parse a group row back; loud on any cut or trailing byte.
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        let mut c = Cursor { buf, pos: 0 };
        let ver = c.u8()?;
        if ver != SPOOL_GROUP_VER {
            return Err(SpoolError::BadVersion(ver));
        }
        let author = c.address()?;
        let msg_ts_ms = i64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let recv_ts_ms = i64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let mut blob = || -> Result<Vec<u8>, SpoolError> {
            let len = c.u32_len()?;
            Ok(c.take(len)?.to_vec())
        };
        let (group_id, sender_key, body) = (blob()?, blob()?, blob()?);
        if c.pos != buf.len() {
            return Err(SpoolError::BadRecord("trailing bytes"));
        }
        Ok(GroupSpoolRecord {
            group_id,
            author,
            sender_key,
            msg_ts_ms,
            recv_ts_ms,
            body,
        })
    }
}

/// TASK-252: the state of a group a locked store refused to save — what
/// `Store::mls_group_save_cas` takes. `base_version` is the row version the
/// state was built on; `prior_unread` says that row was never read (a join
/// on a locked store), so the base is unknown.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupStateSpoolRecord {
    pub group_id: Vec<u8>,
    pub credential_pk: Vec<u8>,
    pub blob: Vec<u8>,
    pub epoch: u64,
    pub base_version: u64,
    pub previous_membership: bool,
    pub prior_unread: bool,
}

impl GroupStateSpoolRecord {
    /// Serialize as the group state row of the module doc.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 17 + 12 + self.group_id.len() + self.credential_pk.len() + self.blob.len(),
        );
        out.push(SPOOL_GROUP_STATE_VER);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.base_version.to_be_bytes());
        let mut flags = 0u8;
        if self.previous_membership {
            flags |= STATE_FLAG_PREVIOUS_MEMBERSHIP;
        }
        if self.prior_unread {
            flags |= STATE_FLAG_PRIOR_UNREAD;
        }
        out.push(flags);
        for field in [&self.group_id, &self.credential_pk, &self.blob] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    /// Parse a group state row back; loud on any cut, unknown flag or
    /// trailing byte.
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        let mut c = Cursor { buf, pos: 0 };
        let ver = c.u8()?;
        if ver != SPOOL_GROUP_STATE_VER {
            return Err(SpoolError::BadVersion(ver));
        }
        let epoch = u64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let base_version = u64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let flags = c.u8()?;
        if flags & !(STATE_FLAG_PREVIOUS_MEMBERSHIP | STATE_FLAG_PRIOR_UNREAD) != 0 {
            return Err(SpoolError::BadRecord("unknown state flags"));
        }
        let mut blob = || -> Result<Vec<u8>, SpoolError> {
            let len = c.u32_len()?;
            Ok(c.take(len)?.to_vec())
        };
        let (group_id, credential_pk, state) = (blob()?, blob()?, blob()?);
        if c.pos != buf.len() {
            return Err(SpoolError::BadRecord("trailing bytes"));
        }
        Ok(GroupStateSpoolRecord {
            group_id,
            credential_pk,
            blob: state,
            epoch,
            base_version,
            previous_membership: flags & STATE_FLAG_PREVIOUS_MEMBERSHIP != 0,
            prior_unread: flags & STATE_FLAG_PRIOR_UNREAD != 0,
        })
    }
}

/// TASK-253: the pre-join snapshot a locked store refused — what
/// `Store::group_prejoin_save` takes. `base_version` is the row version the
/// registry last read or wrote (0: it saw none).
#[derive(Debug, Clone, PartialEq)]
pub struct PrejoinSpoolRecord {
    pub base_version: u64,
    pub blob: Vec<u8>,
}

impl PrejoinSpoolRecord {
    /// Serialize as the pre-join row of the module doc.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 4 + self.blob.len());
        out.push(SPOOL_PREJOIN_VER);
        out.extend_from_slice(&self.base_version.to_be_bytes());
        out.extend_from_slice(&(self.blob.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.blob);
        out
    }

    /// Parse a pre-join row back; loud on any cut or trailing byte.
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        let mut c = Cursor { buf, pos: 0 };
        let ver = c.u8()?;
        if ver != SPOOL_PREJOIN_VER {
            return Err(SpoolError::BadVersion(ver));
        }
        let base_version = u64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let len = c.u32_len()?;
        let blob = c.take(len)?.to_vec();
        if c.pos != buf.len() {
            return Err(SpoolError::BadRecord("trailing bytes"));
        }
        Ok(PrejoinSpoolRecord { base_version, blob })
    }
}

/// TASK-498: a verified meta message a locked store could not apply —
/// the signed LXMF as it arrived, and when.
#[derive(Debug, Clone, PartialEq)]
pub struct MetaSpoolRecord {
    pub received_at: i64,
    pub signed_lxmf: Vec<u8>,
}

impl MetaSpoolRecord {
    /// Serialize as the meta row of the module doc.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 4 + self.signed_lxmf.len());
        out.push(SPOOL_META_VER);
        out.extend_from_slice(&self.received_at.to_be_bytes());
        out.extend_from_slice(&(self.signed_lxmf.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.signed_lxmf);
        out
    }

    /// Parse a meta row back; loud on any cut or trailing byte.
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        let mut c = Cursor { buf, pos: 0 };
        let ver = c.u8()?;
        if ver != SPOOL_META_VER {
            return Err(SpoolError::BadVersion(ver));
        }
        let received_at = i64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let len = c.u32_len()?;
        let signed_lxmf = c.take(len)?.to_vec();
        if c.pos != buf.len() {
            return Err(SpoolError::BadRecord("trailing bytes"));
        }
        Ok(MetaSpoolRecord {
            received_at,
            signed_lxmf,
        })
    }
}

/// TASK-620: an own card a peer was proved on while the store was locked.
#[derive(Debug, Clone, PartialEq)]
pub struct CardAdoptSpoolRecord {
    pub received_at: i64,
    pub secret: Zeroizing<[u8; RENDEZVOUS_SECRET_LEN]>,
    pub peer: [u8; ADDRESS_LEN],
}

impl CardAdoptSpoolRecord {
    /// Serialize as the card row of the module doc.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            1 + 8 + RENDEZVOUS_SECRET_LEN + ADDRESS_LEN,
        ));
        out.push(SPOOL_CARD_ADOPT_VER);
        out.extend_from_slice(&self.received_at.to_be_bytes());
        out.extend_from_slice(self.secret.as_slice());
        out.extend_from_slice(&self.peer);
        out
    }

    /// Parse a card row back; loud on any cut or trailing byte.
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        let mut c = Cursor { buf, pos: 0 };
        let ver = c.u8()?;
        if ver != SPOOL_CARD_ADOPT_VER {
            return Err(SpoolError::BadVersion(ver));
        }
        let received_at = i64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let secret = Zeroizing::new(c.take(RENDEZVOUS_SECRET_LEN)?.try_into().unwrap());
        let peer = c.take(ADDRESS_LEN)?.try_into().unwrap();
        if c.pos != buf.len() {
            return Err(SpoolError::BadRecord("trailing bytes"));
        }
        Ok(CardAdoptSpoolRecord {
            received_at,
            secret,
            peer,
        })
    }
}

/// One spool row, any kind.
#[derive(Debug, Clone, PartialEq)]
pub enum SpoolEntry {
    Lxmf(SpoolRecord),
    Group(GroupSpoolRecord),
    GroupState(GroupStateSpoolRecord),
    Prejoin(PrejoinSpoolRecord),
    Meta(MetaSpoolRecord),
    CardAdopt(CardAdoptSpoolRecord),
}

impl SpoolEntry {
    /// Tell the kind by the first byte and parse it.
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        match buf.first() {
            Some(&SPOOL_GROUP_VER) => GroupSpoolRecord::decode(buf).map(Self::Group),
            Some(&SPOOL_GROUP_STATE_VER) => {
                GroupStateSpoolRecord::decode(buf).map(Self::GroupState)
            }
            Some(&SPOOL_PREJOIN_VER) => PrejoinSpoolRecord::decode(buf).map(Self::Prejoin),
            Some(&SPOOL_META_VER) => MetaSpoolRecord::decode(buf).map(Self::Meta),
            Some(&SPOOL_CARD_ADOPT_VER) => CardAdoptSpoolRecord::decode(buf).map(Self::CardAdopt),
            _ => SpoolRecord::decode(buf).map(Self::Lxmf),
        }
    }
}

/// Seal a row to this node's own epoch 0 (module doc). Needs no DEK: the
/// identity is in RAM while the node runs, locked or not.
pub fn seal_to_self(me: &PrivateIdentity, rec: &SpoolRecord) -> Result<Vec<u8>, SpoolError> {
    seal_encoded_to_self(me, &rec.encode())
}

/// [`seal_to_self`] for a group row (TASK-219).
pub fn seal_group_to_self(
    me: &PrivateIdentity,
    rec: &GroupSpoolRecord,
) -> Result<Vec<u8>, SpoolError> {
    seal_encoded_to_self(me, &rec.encode())
}

/// [`seal_to_self`] for a group state row (TASK-252).
pub fn seal_group_state_to_self(
    me: &PrivateIdentity,
    rec: &GroupStateSpoolRecord,
) -> Result<Vec<u8>, SpoolError> {
    seal_encoded_to_self(me, &rec.encode())
}

/// [`seal_to_self`] for a pre-join row (TASK-253).
pub fn seal_prejoin_to_self(
    me: &PrivateIdentity,
    rec: &PrejoinSpoolRecord,
) -> Result<Vec<u8>, SpoolError> {
    seal_encoded_to_self(me, &rec.encode())
}

/// [`seal_to_self`] for a deferred meta row (TASK-498).
pub fn seal_meta_to_self(
    me: &PrivateIdentity,
    rec: &MetaSpoolRecord,
) -> Result<Vec<u8>, SpoolError> {
    seal_encoded_to_self(me, &rec.encode())
}

/// [`seal_to_self`] for a card adopted while locked (TASK-620).
pub fn seal_card_adopt_to_self(
    me: &PrivateIdentity,
    rec: &CardAdoptSpoolRecord,
) -> Result<Vec<u8>, SpoolError> {
    seal_encoded_to_self(me, &rec.encode())
}

fn seal_encoded_to_self(me: &PrivateIdentity, plain: &[u8]) -> Result<Vec<u8>, SpoolError> {
    let public = me.public();
    let (_, mlkem_ek) = derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());
    seal_offline_envelope(
        &public.hash(),
        &public.encryption_pub_bytes(),
        &mlkem_ek,
        plain,
    )
    .map_err(SpoolError::Seal)
}

/// Open a row on drain with the epoch-0 keys of `me`, then decode it.
pub fn unseal(me: &PrivateIdentity, sealed: &[u8]) -> Result<SpoolEntry, SpoolError> {
    let (mlkem_dk, _) = derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());
    let (_, plain) = open_offline_envelope(me, &mlkem_dk, sealed).map_err(SpoolError::Decrypt)?;
    SpoolEntry::decode(&plain)
}

/// TASK-484: seal the key of the pull of `file_id` to this node's own epoch
/// 0, like a spool row, so a locked store can verify its segments. Not a
/// spool row: it lives in `file_transfers.key_copy`. The plaintext names the
/// file, so a copy moved to another pull's row does not open there:
/// `SPOOL_FILE_KEY_VER | file_id | key`.
pub fn seal_file_key_to_self(
    me: &PrivateIdentity,
    file_id: &[u8; FILE_ID_LEN],
    key: &[u8; FILE_KEY_LEN],
) -> Result<Vec<u8>, SpoolError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(1 + FILE_ID_LEN + FILE_KEY_LEN));
    plain.push(SPOOL_FILE_KEY_VER);
    plain.extend_from_slice(file_id);
    plain.extend_from_slice(key);
    seal_encoded_to_self(me, &plain)
}

/// TASK-484: open a copy [`seal_file_key_to_self`] made for `file_id`.
pub fn unseal_file_key(
    me: &PrivateIdentity,
    file_id: &[u8; FILE_ID_LEN],
    sealed: &[u8],
) -> Result<Zeroizing<[u8; FILE_KEY_LEN]>, SpoolError> {
    let (mlkem_dk, _) = derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());
    let (_, plain) = open_offline_envelope(me, &mlkem_dk, sealed).map_err(SpoolError::Decrypt)?;
    let plain = Zeroizing::new(plain);
    let (Some((&ver, rest)), true) = (
        plain.split_first(),
        plain.len() == 1 + FILE_ID_LEN + FILE_KEY_LEN,
    ) else {
        return Err(SpoolError::BadRecord("file key copy length"));
    };
    if ver != SPOOL_FILE_KEY_VER {
        return Err(SpoolError::BadVersion(ver));
    }
    let (named, key) = rest.split_at(FILE_ID_LEN);
    if named != file_id {
        return Err(SpoolError::BadRecord("file key copy names another file"));
    }
    let mut out = Zeroizing::new([0u8; FILE_KEY_LEN]);
    out.copy_from_slice(key);
    Ok(out)
}

/// TASK-542: seal the wire of a send held for `dest` to this node's own
/// epoch 0, like a spool row, so its mirror row is written while the store
/// is locked and opens after a locked restart. Not a spool row: it lives in
/// `blocked_sends_spool`. The plaintext names the peer, so a row moved to
/// another peer's queue does not open there:
/// `SPOOL_HELD_SEND_VER | dest | wire`.
pub fn seal_held_send_to_self(
    me: &PrivateIdentity,
    dest: &[u8; ADDRESS_LEN],
    wire: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    seal_held_row(SPOOL_HELD_SEND_VER, me, dest, wire)
}

/// TASK-542: open a row [`seal_held_send_to_self`] made for `dest`.
pub fn unseal_held_send(
    me: &PrivateIdentity,
    dest: &[u8; ADDRESS_LEN],
    sealed: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    unseal_held_row(SPOOL_HELD_SEND_VER, me, dest, sealed)
}

/// TASK-552: [`seal_held_send_to_self`] for an inbound item held for
/// `sender`'s card, under its own tag, so a row of one mirror does not open
/// as a row of the other: `SPOOL_HELD_INBOUND_VER | sender | wire`.
pub fn seal_held_inbound_to_self(
    me: &PrivateIdentity,
    sender: &[u8; ADDRESS_LEN],
    wire: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    seal_held_row(SPOOL_HELD_INBOUND_VER, me, sender, wire)
}

/// TASK-552: open a row [`seal_held_inbound_to_self`] made for `sender`.
pub fn unseal_held_inbound(
    me: &PrivateIdentity,
    sender: &[u8; ADDRESS_LEN],
    sealed: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    unseal_held_row(SPOOL_HELD_INBOUND_VER, me, sender, sealed)
}

/// TASK-836: seal the body of a service message owed to `peer` to this
/// node's own epoch 0, as a held send is, so its row is written and read
/// while the store is locked. The plaintext names the peer, so a body moved
/// to another peer's row does not open there:
/// `SPOOL_OWED_SERVICE_VER | peer | body`.
pub fn seal_owed_service_to_self(
    me: &PrivateIdentity,
    peer: &[u8; ADDRESS_LEN],
    body: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    seal_held_row(SPOOL_OWED_SERVICE_VER, me, peer, body)
}

/// TASK-836: open a body [`seal_owed_service_to_self`] made for `peer`.
pub fn unseal_owed_service(
    me: &PrivateIdentity,
    peer: &[u8; ADDRESS_LEN],
    sealed: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    unseal_held_row(SPOOL_OWED_SERVICE_VER, me, peer, sealed)
}

fn seal_held_row(
    tag: u8,
    me: &PrivateIdentity,
    peer: &[u8; ADDRESS_LEN],
    wire: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(1 + ADDRESS_LEN + wire.len()));
    plain.push(tag);
    plain.extend_from_slice(peer);
    plain.extend_from_slice(wire);
    seal_encoded_to_self(me, &plain)
}

fn unseal_held_row(
    tag: u8,
    me: &PrivateIdentity,
    peer: &[u8; ADDRESS_LEN],
    sealed: &[u8],
) -> Result<Vec<u8>, SpoolError> {
    let (mlkem_dk, _) = derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());
    let (_, plain) = open_offline_envelope(me, &mlkem_dk, sealed).map_err(SpoolError::Decrypt)?;
    let plain = Zeroizing::new(plain);
    let Some((&ver, rest)) = plain.split_first() else {
        return Err(SpoolError::BadRecord("held row empty"));
    };
    if ver != tag {
        return Err(SpoolError::BadVersion(ver));
    }
    let Some((named, wire)) = rest.split_at_checked(ADDRESS_LEN) else {
        return Err(SpoolError::BadRecord("held row truncated"));
    };
    if named != peer {
        return Err(SpoolError::BadRecord("held row names another peer"));
    }
    Ok(wire.to_vec())
}

fn put_opt_blob(out: &mut Vec<u8>, blob: Option<&[u8]>) {
    match blob {
        Some(b) => {
            out.push(1);
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }
        None => out.push(0),
    }
}

/// A `(String, Vec<u8>)` pair (image type+bytes / file name+bytes): a presence flag,
/// then name/type as a length-prefixed blob, then bytes as a length-prefixed blob.
fn put_opt_attach(out: &mut Vec<u8>, attach: Option<&(String, Vec<u8>)>) {
    match attach {
        Some((name, bytes)) => {
            out.push(1);
            let nb = name.as_bytes();
            out.extend_from_slice(&(nb.len() as u32).to_be_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SpoolError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(SpoolError::BadRecord("overflow"))?;
        if end > self.buf.len() {
            return Err(SpoolError::BadRecord("truncated"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, SpoolError> {
        Ok(self.take(1)?[0])
    }
    /// Read an address ([`ADDRESS_LEN`] bytes) — the record's `source_hash`.
    fn address(&mut self) -> Result<[u8; ADDRESS_LEN], SpoolError> {
        Ok(self.take(ADDRESS_LEN)?.try_into().unwrap())
    }
    fn u32_len(&mut self) -> Result<usize, SpoolError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn opt_blob(&mut self) -> Result<Option<Vec<u8>>, SpoolError> {
        if self.u8()? == 1 {
            let len = self.u32_len()?;
            Ok(Some(self.take(len)?.to_vec()))
        } else {
            Ok(None)
        }
    }
    fn f64(&mut self) -> Result<f64, SpoolError> {
        Ok(f64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn opt_attach(&mut self) -> Result<Option<(String, Vec<u8>)>, SpoolError> {
        if self.u8()? == 1 {
            let nlen = self.u32_len()?;
            let name = String::from_utf8(self.take(nlen)?.to_vec())
                .map_err(|_| SpoolError::BadRecord("attach name not utf8"))?;
            let blen = self.u32_len()?;
            let bytes = self.take(blen)?.to_vec();
            Ok(Some((name, bytes)))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        content: &[u8],
        title: Option<&[u8]>,
        ttl: Option<u32>,
        rq: Option<&[u8]>,
    ) -> SpoolRecord {
        SpoolRecord {
            source_hash: [0xAB; ADDRESS_LEN],
            title: title.map(|t| t.to_vec()),
            content: content.to_vec(),
            received_at: 1_700_000_000_123,
            ttl_secs: ttl,
            reply_quote: rq.map(|r| r.to_vec()),
            lxmf_timestamp: 1_700_000_000.5,
            image: None,
            file: None,
            msg_hash: None,
            file_ref: None,
            voice: false,
            reply_to: None,
            attachments_dropped: 0,
        }
    }

    /// `rec` as a v5 record wrote it: no dropped attachment count.
    fn as_v5(rec: &SpoolRecord) -> Vec<u8> {
        let mut bytes = rec.encode();
        bytes[0] = SPOOL_VER_NO_DROPPED;
        let count_at = bytes.len() - 4 - rec.content.len() - 4;
        let count: Vec<u8> = bytes.drain(count_at..count_at + 4).collect();
        assert_eq!(
            count,
            rec.attachments_dropped.to_be_bytes(),
            "the count sits where the doc says"
        );
        bytes
    }

    /// TASK-751: a message spooled while locked keeps how many attachments
    /// the parse dropped, and a v5 row, spooled before the field, still
    /// reads with none dropped.
    #[test]
    fn a_spooled_message_keeps_its_dropped_count_and_v5_still_reads() {
        let mut rec = sample(b"", None, None, None);
        rec.attachments_dropped = 3;
        assert_eq!(SpoolRecord::decode(&rec.encode()).unwrap(), rec);
        let old = sample(b"before the upgrade", None, None, None);
        assert_eq!(SpoolRecord::decode(&as_v5(&old)).unwrap(), old);
        let mut dropped_then = old.clone();
        dropped_then.attachments_dropped = 2;
        assert_eq!(
            SpoolRecord::decode(&as_v5(&dropped_then))
                .unwrap()
                .attachments_dropped,
            0,
            "a v5 row carries no count"
        );
    }

    /// TASK-433: a reply spooled while locked keeps its target, and a v4
    /// row, spooled before the field, still reads as naming none.
    #[test]
    fn a_spooled_reply_keeps_its_target_and_v4_still_reads() {
        for target in [
            min_lxmf::ReplyTarget::Sent(7.25),
            min_lxmf::ReplyTarget::Received(7.25),
        ] {
            let mut rec = sample(b"ok", None, None, Some(b"q"));
            rec.reply_to = Some(target);
            assert_eq!(SpoolRecord::decode(&rec.encode()).unwrap(), rec);
        }
        let rec = sample(b"before the upgrade", None, None, None);
        let mut v4 = as_v5(&rec);
        v4[0] = SPOOL_VER_NO_REPLY_TO;
        let tag_at = v4.len() - 4 - rec.content.len() - 1;
        assert_eq!(v4.remove(tag_at), REPLY_TO_NONE);
        assert_eq!(SpoolRecord::decode(&v4).unwrap(), rec);
    }

    #[test]
    fn codec_roundtrip_all_combos() {
        let cases = [
            sample(b"hello mesh", Some(b"Title"), Some(3600), Some(b"quoted")),
            sample(b"", None, None, None),
            sample(&[0u8; 500], Some(b""), Some(0), Some(b"")),
            sample(&[0xFF; 32], None, Some(u32::MAX), None),
        ];
        for rec in cases {
            let bytes = rec.encode();
            let back = SpoolRecord::decode(&bytes).unwrap();
            assert_eq!(rec, back);
        }
    }

    #[test]
    fn codec_roundtrip_with_attachments() {
        let mut rec = sample(b"see photo", Some(b"Bob"), Some(60), Some(b"q"));
        rec.image = Some((
            "image/png".to_string(),
            vec![0x89, 0x50, 0x4E, 0x47, 0u8, 1, 2, 3],
        ));
        rec.file = Some(("doc.pdf".to_string(), vec![0xFF; 1024]));
        let back = SpoolRecord::decode(&rec.encode()).unwrap();
        assert_eq!(rec, back);

        // only image / only file / empty bytes.
        let mut img_only = sample(b"", None, None, None);
        img_only.image = Some(("image/jpeg".to_string(), vec![]));
        assert_eq!(SpoolRecord::decode(&img_only.encode()).unwrap(), img_only);

        let mut file_only = sample(b"x", Some(b"t"), None, None);
        file_only.file = Some(("名前.bin".to_string(), vec![7, 7, 7]));
        assert_eq!(SpoolRecord::decode(&file_only.encode()).unwrap(), file_only);
    }

    /// TASK-174: a v1 row (no attachment fields) is refused, not read as v3.
    #[test]
    fn v1_record_is_refused() {
        const RETIRED_V1: u8 = 1;
        let rec = sample(b"legacy body", Some(b"Old"), Some(10), Some(b"oldq"));
        assert_eq!(SpoolRecord::decode(&rec.encode()).unwrap(), rec, "control");
        let mut v1 = Vec::new();
        v1.push(RETIRED_V1);
        v1.extend_from_slice(&rec.source_hash);
        v1.extend_from_slice(&rec.received_at.to_be_bytes());
        v1.extend_from_slice(&rec.lxmf_timestamp.to_be_bytes());
        v1.push(1);
        v1.extend_from_slice(&10u32.to_be_bytes());
        put_opt_blob(&mut v1, rec.title.as_deref());
        put_opt_blob(&mut v1, rec.reply_quote.as_deref());
        v1.extend_from_slice(&(rec.content.len() as u32).to_be_bytes());
        v1.extend_from_slice(&rec.content);

        assert!(matches!(
            SpoolRecord::decode(&v1),
            Err(SpoolError::BadVersion(RETIRED_V1))
        ));
    }

    #[test]
    fn seal_to_self_roundtrip() {
        let me = PrivateIdentity::generate();
        let mut rec = sample(b"secret while locked", Some(b"Alice"), Some(60), None);
        rec.image = Some(("image/png".to_string(), vec![1, 2, 3, 4]));
        let sealed = seal_to_self(&me, &rec).unwrap();
        assert_eq!(
            sealed[..2],
            [
                min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX,
                min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER
            ],
            "the hybrid offline envelope"
        );
        let back = unseal(&me, &sealed).unwrap();
        assert_eq!(SpoolEntry::Lxmf(rec), back);
    }

    /// TASK-484: a file key copy opens with this identity, for its own
    /// file only, and for no other identity.
    #[test]
    fn a_file_key_copy_opens_only_for_its_file() {
        let me = PrivateIdentity::generate();
        let (file_id, key) = ([0x1D; FILE_ID_LEN], [0x6B; FILE_KEY_LEN]);
        let sealed = seal_file_key_to_self(&me, &file_id, &key).unwrap();
        assert_eq!(*unseal_file_key(&me, &file_id, &sealed).unwrap(), key);
        assert!(matches!(
            unseal_file_key(&me, &[0x2E; FILE_ID_LEN], &sealed),
            Err(SpoolError::BadRecord(_))
        ));
        let other = PrivateIdentity::generate();
        assert!(matches!(
            unseal_file_key(&other, &file_id, &sealed),
            Err(SpoolError::Decrypt(_))
        ));
        assert!(
            unseal(&me, &sealed).is_err(),
            "not a spool row: the drain does not take it"
        );
    }

    /// TASK-552: a held inbound item's row opens only for its sender, and a
    /// row of one mirror does not open as a row of the other.
    #[test]
    fn a_held_inbound_row_is_no_held_send_row() {
        let me = PrivateIdentity::generate();
        let peer = [0x3D; ADDRESS_LEN];
        let inbound = seal_held_inbound_to_self(&me, &peer, b"letter").unwrap();
        assert_eq!(
            unseal_held_inbound(&me, &peer, &inbound).unwrap(),
            b"letter"
        );
        assert!(matches!(
            unseal_held_inbound(&me, &[0x4E; ADDRESS_LEN], &inbound),
            Err(SpoolError::BadRecord(_))
        ));
        assert!(matches!(
            unseal_held_send(&me, &peer, &inbound),
            Err(SpoolError::BadVersion(SPOOL_HELD_INBOUND_VER))
        ));
        let send = seal_held_send_to_self(&me, &peer, b"letter").unwrap();
        assert!(matches!(
            unseal_held_inbound(&me, &peer, &send),
            Err(SpoolError::BadVersion(SPOOL_HELD_SEND_VER))
        ));
    }

    /// TASK-542: a held send's row opens only for its peer, with our identity,
    /// and is no spool row and no file key copy.
    #[test]
    fn a_held_send_row_opens_only_for_its_peer() {
        let me = PrivateIdentity::generate();
        let dest = [0x3C; ADDRESS_LEN];
        let sealed = seal_held_send_to_self(&me, &dest, b"signed lxmf").unwrap();
        assert_eq!(
            unseal_held_send(&me, &dest, &sealed).unwrap(),
            b"signed lxmf"
        );
        assert!(matches!(
            unseal_held_send(&me, &[0x4D; ADDRESS_LEN], &sealed),
            Err(SpoolError::BadRecord(_))
        ));
        let other = PrivateIdentity::generate();
        assert!(matches!(
            unseal_held_send(&other, &dest, &sealed),
            Err(SpoolError::Decrypt(_))
        ));
        assert!(unseal(&me, &sealed).is_err(), "not a spool row");
        assert!(
            unseal_file_key(&me, &[0x1D; FILE_ID_LEN], &sealed).is_err(),
            "not a file key copy"
        );
    }

    fn group_sample() -> GroupSpoolRecord {
        GroupSpoolRecord {
            group_id: vec![0xE1; 32],
            author: [0xA1; ADDRESS_LEN],
            sender_key: vec![0x5C; 32],
            msg_ts_ms: 1_700_000_000_123,
            recv_ts_ms: 1_700_000_000_456,
            body: b"group body".to_vec(),
        }
    }

    #[test]
    fn a_group_row_seals_and_comes_back_as_a_group_row() {
        let me = PrivateIdentity::generate();
        let rec = group_sample();
        let sealed = seal_group_to_self(&me, &rec).unwrap();
        assert_eq!(unseal(&me, &sealed).unwrap(), SpoolEntry::Group(rec));
    }

    #[test]
    fn a_group_row_cut_or_padded_is_loud() {
        let bytes = group_sample().encode();
        for cut in [1, ADDRESS_LEN, bytes.len() - 1] {
            assert!(
                GroupSpoolRecord::decode(&bytes[..cut]).is_err(),
                "cut {cut}"
            );
        }
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(GroupSpoolRecord::decode(&padded).is_err());
    }

    #[test]
    fn the_group_tag_is_none_of_the_lxmf_versions() {
        let tags = [
            SPOOL_VER,
            SPOOL_VER_NO_REPLY_TO,
            SPOOL_GROUP_VER,
            SPOOL_GROUP_STATE_VER,
            SPOOL_PREJOIN_VER,
            SPOOL_META_VER,
            SPOOL_CARD_ADOPT_VER,
        ];
        for (i, a) in tags.iter().enumerate() {
            for b in &tags[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn a_meta_row_seals_opens_and_is_loud_on_cuts() {
        let me = PrivateIdentity::generate();
        let rec = MetaSpoolRecord {
            received_at: 1_700_000_000_789,
            signed_lxmf: vec![0x4E; 300],
        };
        let sealed = seal_meta_to_self(&me, &rec).expect("seal");
        assert_eq!(
            unseal(&me, &sealed).expect("unseal"),
            SpoolEntry::Meta(rec.clone())
        );
        let bytes = rec.encode();
        for cut in [1, 9, bytes.len() - 1] {
            assert!(MetaSpoolRecord::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut padded = bytes;
        padded.push(0);
        assert!(MetaSpoolRecord::decode(&padded).is_err());
    }

    #[test]
    fn a_card_row_seals_opens_and_is_loud_on_cuts() {
        let me = PrivateIdentity::generate();
        let rec = CardAdoptSpoolRecord {
            received_at: 1_700_000_000_321,
            secret: Zeroizing::new([0x5A; RENDEZVOUS_SECRET_LEN]),
            peer: [0xB2; ADDRESS_LEN],
        };
        let sealed = seal_card_adopt_to_self(&me, &rec).expect("seal");
        assert_eq!(
            unseal(&me, &sealed).expect("unseal"),
            SpoolEntry::CardAdopt(rec.clone())
        );
        let bytes = rec.encode();
        for cut in [1, 9, bytes.len() - 1] {
            assert!(
                CardAdoptSpoolRecord::decode(&bytes[..cut]).is_err(),
                "cut {cut}"
            );
        }
        let mut padded = bytes.to_vec();
        padded.push(0);
        assert!(CardAdoptSpoolRecord::decode(&padded).is_err());
    }

    #[test]
    fn a_prejoin_row_seals_opens_and_is_loud_on_cuts() {
        let me = PrivateIdentity::generate();
        let rec = PrejoinSpoolRecord {
            base_version: 4,
            blob: vec![0x44; 200],
        };
        let sealed = seal_prejoin_to_self(&me, &rec).expect("seal");
        assert_eq!(
            unseal(&me, &sealed).expect("unseal"),
            SpoolEntry::Prejoin(rec.clone())
        );
        let bytes = rec.encode();
        for cut in [1, 9, 12, bytes.len() - 1] {
            assert!(
                PrejoinSpoolRecord::decode(&bytes[..cut]).is_err(),
                "cut {cut}"
            );
        }
        let mut padded = bytes;
        padded.push(0);
        assert!(PrejoinSpoolRecord::decode(&padded).is_err());
    }

    fn group_state() -> GroupStateSpoolRecord {
        GroupStateSpoolRecord {
            group_id: vec![0x11; 16],
            credential_pk: vec![0x22; 32],
            blob: vec![0x33; 300],
            epoch: 7,
            base_version: 3,
            previous_membership: true,
            prior_unread: false,
        }
    }

    #[test]
    fn a_group_state_row_seals_and_opens_as_itself() {
        let me = PrivateIdentity::generate();
        for prior_unread in [false, true] {
            let rec = GroupStateSpoolRecord {
                prior_unread,
                ..group_state()
            };
            let sealed = seal_group_state_to_self(&me, &rec).expect("seal");
            assert_eq!(
                unseal(&me, &sealed).expect("unseal"),
                SpoolEntry::GroupState(rec)
            );
        }
    }

    #[test]
    fn a_group_state_row_is_loud_on_cuts_flags_and_trailing_bytes() {
        let bytes = group_state().encode();
        for cut in [1, 9, 17, 18, bytes.len() - 1] {
            assert!(
                GroupStateSpoolRecord::decode(&bytes[..cut]).is_err(),
                "cut {cut}"
            );
        }
        let mut padded = bytes.clone();
        padded.push(0);
        assert!(GroupStateSpoolRecord::decode(&padded).is_err());
        let mut flagged = bytes;
        flagged[17] |= 0b100;
        assert!(GroupStateSpoolRecord::decode(&flagged).is_err());
    }

    #[test]
    fn unseal_wrong_identity_fails() {
        let me = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();
        let sealed = seal_to_self(&me, &sample(b"x", None, None, None)).unwrap();
        assert!(unseal(&other, &sealed).is_err());
    }

    #[test]
    fn decode_truncated_is_loud() {
        let mut rec = sample(b"payload", Some(b"t"), Some(1), None);
        rec.image = Some(("image/png".to_string(), vec![9; 16]));
        let bytes = rec.encode();
        for cut in [0, 1, 10, bytes.len() - 1] {
            assert!(
                SpoolRecord::decode(&bytes[..cut]).is_err(),
                "cut={cut} should fail"
            );
        }
    }

    /// TASK-332: the voice mark and the reference come back from the spool;
    /// a v3 row, which has neither, is refused rather than read as text.
    #[test]
    fn v4_carries_the_voice_mark_and_the_reference() {
        let mut voice = sample(b"", None, None, None);
        voice.file = Some(("voice_1.m4a".to_string(), vec![5; 40]));
        voice.voice = true;
        let mut by_ref = sample(b"see file", None, None, None);
        by_ref.file_ref = Some(Box::new(
            min_lxmf::FileRef::new([1; 32], [2; 32], [3; 32], 9_000_000, "r.pdf", "a/b").unwrap(),
        ));
        for rec in [voice, by_ref] {
            assert_eq!(SpoolRecord::decode(&rec.encode()).unwrap(), rec);
        }

        let mut v3 = sample(b"p", None, None, None).encode();
        v3[0] = 3;
        assert!(matches!(
            SpoolRecord::decode(&v3),
            Err(SpoolError::BadVersion(3))
        ));
    }

    /// TASK-332: a voice flag other than 0/1 and a reference that does not
    /// decode are loud, not read as "no".
    #[test]
    fn a_bad_voice_flag_or_reference_is_loud() {
        let rec = sample(b"x", None, None, None);
        let bytes = rec.encode();
        // ver | source | received_at | lxmf_ts | ttl flag | title | quote
        // | image | file | msg_hash: the voice flag follows.
        let flag_at = 1 + ADDRESS_LEN + 8 + 8 + 1 + 1 + 1 + 1 + 1 + 1;
        assert_eq!(bytes[flag_at], 0, "the flag sits where the doc says");
        let mut flag = bytes.clone();
        flag[flag_at] = 2;
        assert!(matches!(
            SpoolRecord::decode(&flag),
            Err(SpoolError::BadRecord("voice flag"))
        ));
        let mut bad_ref = bytes[..=flag_at].to_vec();
        put_opt_blob(&mut bad_ref, Some(&[0xEE; 8]));
        bad_ref.extend_from_slice(&bytes[flag_at + 2..]);
        assert!(matches!(
            SpoolRecord::decode(&bad_ref),
            Err(SpoolError::BadRecord("file reference"))
        ));
    }

    #[test]
    fn decode_bad_version_rejected() {
        let mut bytes = sample(b"p", None, None, None).encode();
        bytes[0] = 9;
        assert!(matches!(
            SpoolRecord::decode(&bytes),
            Err(SpoolError::BadVersion(9))
        ));
    }
}
