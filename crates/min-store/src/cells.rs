// SPDX-License-Identifier: Apache-2.0
//! Every sealed cell of the store, named once.
//!
//! A cell's place (`table.column`) goes into the AEAD associated data, so a
//! blob copied into another column fails to open. The domain picks the key.

/// Where a sealed value lives and which key domain seals it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cell {
    pub(crate) column: &'static str,
    pub(crate) domain: &'static [u8],
    pub(crate) place: &'static str,
}

impl Cell {
    /// `table.column`, bound into the AEAD associated data.
    pub(crate) fn place(&self) -> &'static [u8] {
        self.place.as_bytes()
    }
}

/// HKDF domain of message-store columns. Distinct from the identity domain
/// in `min-ffi`, so one device DEK keys both contexts independently.
const STORE_BLOB_DOMAIN: &[u8] = b"min-store-blob-v1";
/// HKDF domain of the propagation queue payload.
const PROP_BLOB_DOMAIN: &[u8] = b"min-store-prop-v1";
/// HKDF domain of the per-identity MLS provider state.
const MLS_STATE_DOMAIN: &[u8] = b"min-ratchet-state-v1";
/// HKDF domain of per-group MLS state.
const MLS_GROUPS_DOMAIN: &[u8] = b"min-ratchet-group-state-v1";
/// HKDF domain of the pre-join provider state.
const GROUP_PREJOIN_DOMAIN: &[u8] = b"min-group-prejoin-v1";
/// HKDF domain of the own-prekeys file.
const OWN_PREKEYS_DOMAIN: &[u8] = b"min-store-own-prekeys-v1";
/// HKDF domain of the contacts' rendezvous secrets.
const RENDEZVOUS_DOMAIN: &[u8] = b"min-store-rendezvous-v1";
/// HKDF domain of the pair-secrets file.
const PAIR_SECRETS_DOMAIN: &[u8] = b"min-store-pair-secrets-v1";

macro_rules! cells {
    ($($name:ident = $table:literal, $column:literal, $domain:expr;)*) => {
        $(
            pub(crate) const $name: Cell = Cell {
                column: $column,
                domain: $domain,
                place: concat!($table, ".", $column),
            };
        )*
    };
}

cells! {
    INBOX_TITLE = "inbox", "title", STORE_BLOB_DOMAIN;
    INBOX_CONTENT = "inbox", "content", STORE_BLOB_DOMAIN;
    INBOX_REPLY_QUOTE = "inbox", "reply_quote", STORE_BLOB_DOMAIN;
    INBOX_EDIT_CONTENT = "inbox", "edit_content", STORE_BLOB_DOMAIN;
    DIRECT_HELD_EDIT_CONTENT = "direct_held_edits", "edit_content", STORE_BLOB_DOMAIN;
    DIRECT_HELD_REACTION_EMOJI = "direct_held_reactions", "emoji", STORE_BLOB_DOMAIN;
    INBOX_IMAGE_BYTES = "inbox", "image_bytes", STORE_BLOB_DOMAIN;
    INBOX_IMAGE_TYPE = "inbox", "image_type", STORE_BLOB_DOMAIN;
    INBOX_FILE_NAME = "inbox", "file_name", STORE_BLOB_DOMAIN;
    INBOX_FILE_BYTES = "inbox", "file_bytes", STORE_BLOB_DOMAIN;
    INBOX_REACTION_MINE = "inbox", "reaction_mine_emoji", STORE_BLOB_DOMAIN;
    INBOX_REACTION_THEIRS = "inbox", "reaction_theirs_emoji", STORE_BLOB_DOMAIN;
    INBOX_ARRIVAL = "inbox", "arrival", STORE_BLOB_DOMAIN;
    OUTBOX_PAYLOAD = "outbox", "payload", STORE_BLOB_DOMAIN;
    OUTBOX_CONTENT = "outbox", "content", STORE_BLOB_DOMAIN;
    OUTBOX_TITLE = "outbox", "title", STORE_BLOB_DOMAIN;
    OUTBOX_REPLY_QUOTE = "outbox", "reply_quote", STORE_BLOB_DOMAIN;
    OUTBOX_EDIT_CONTENT = "outbox", "edit_content", STORE_BLOB_DOMAIN;
    OUTBOX_IMAGE_BYTES = "outbox", "image_bytes", STORE_BLOB_DOMAIN;
    OUTBOX_IMAGE_TYPE = "outbox", "image_type", STORE_BLOB_DOMAIN;
    OUTBOX_FILE_NAME = "outbox", "file_name", STORE_BLOB_DOMAIN;
    OUTBOX_FILE_BYTES = "outbox", "file_bytes", STORE_BLOB_DOMAIN;
    OUTBOX_REACTION_MINE = "outbox", "reaction_mine_emoji", STORE_BLOB_DOMAIN;
    OUTBOX_REACTION_THEIRS = "outbox", "reaction_theirs_emoji", STORE_BLOB_DOMAIN;
    BLOCKED_SEND_WIRE = "blocked_sends_spool", "wire", STORE_BLOB_DOMAIN;
    HELD_INBOUND_WIRE = "held_inbound_spool", "wire", STORE_BLOB_DOMAIN;
    GROUP_INBOX_PLAINTEXT = "group_inbox", "plaintext", STORE_BLOB_DOMAIN;
    ROSTER_NAME = "rosters", "name", STORE_BLOB_DOMAIN;
    ROSTER_POST_CONTENT = "roster_posts", "content", STORE_BLOB_DOMAIN;
    PROPAGATION_PAYLOAD = "propagation_queue", "payload", PROP_BLOB_DOMAIN;
    MLS_STATE_BLOB = "mls_state", "blob", MLS_STATE_DOMAIN;
    MLS_GROUPS_BLOB = "mls_groups", "blob", MLS_GROUPS_DOMAIN;
    GROUP_PREJOIN_BLOB = "group_prejoin", "blob", GROUP_PREJOIN_DOMAIN;
    FILES_KEY = "files", "file_key", STORE_BLOB_DOMAIN;
    FILES_NAME = "files", "name", STORE_BLOB_DOMAIN;
    FILES_MIME = "files", "mime", STORE_BLOB_DOMAIN;
    FILES_PREVIEW = "files", "preview", STORE_BLOB_DOMAIN;
    DRAFT_TEXT = "drafts", "text", STORE_BLOB_DOMAIN;
    DRAFT_REPLY = "drafts", "reply", STORE_BLOB_DOMAIN;
    ACCOUNT_STATE_VALUE = "account_state", "value", STORE_BLOB_DOMAIN;
    RENDEZVOUS_SECRET = "rendezvous_secrets", "secret", RENDEZVOUS_DOMAIN;
    RENDEZVOUS_CANDIDATE = "rendezvous_secrets", "candidate", RENDEZVOUS_DOMAIN;
    RENDEZVOUS_EARLIER = "rendezvous_secrets", "earlier", RENDEZVOUS_DOMAIN;
    RENDEZVOUS_PENDING = "rendezvous_secrets", "pending", RENDEZVOUS_DOMAIN;
    CARD_SECRET = "card_secrets", "secret", RENDEZVOUS_DOMAIN;
}

/// The own-prekeys file. It lives beside the database, not in a table.
pub(crate) const OWN_PREKEYS_FILE: Cell = Cell {
    column: "file",
    domain: OWN_PREKEYS_DOMAIN,
    place: "own_prekeys.file",
};

/// The pair-secrets file, beside the database like the own-prekeys file.
pub(crate) const PAIR_SECRETS_FILE: Cell = Cell {
    column: "file",
    domain: PAIR_SECRETS_DOMAIN,
    place: "pair_secrets.file",
};

/// The four attachment cells of one message table.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AttachCells {
    pub(crate) image_bytes: Cell,
    pub(crate) image_type: Cell,
    pub(crate) file_name: Cell,
    pub(crate) file_bytes: Cell,
}

pub(crate) const INBOX_ATTACH: AttachCells = AttachCells {
    image_bytes: INBOX_IMAGE_BYTES,
    image_type: INBOX_IMAGE_TYPE,
    file_name: INBOX_FILE_NAME,
    file_bytes: INBOX_FILE_BYTES,
};

pub(crate) const OUTBOX_ATTACH: AttachCells = AttachCells {
    image_bytes: OUTBOX_IMAGE_BYTES,
    image_type: OUTBOX_IMAGE_TYPE,
    file_name: OUTBOX_FILE_NAME,
    file_bytes: OUTBOX_FILE_BYTES,
};
