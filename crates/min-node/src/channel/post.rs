// SPDX-License-Identifier: Apache-2.0
//! Channel post, pull cursor and post bundle (design
//! `CHANNEL-DISCOVERY`, slice S2).
//!
//! A post is encrypted **once** under the channel content key `K_ch` and
//! signed by its publisher; every reader gets the same bytes. Readers pull
//! posts after a cursor, the owner pushes nothing. The signature, not the
//! sender, names the author, and a reader accepts it only from the channel
//! key or a publisher its card lists.
//!
//! # Post format (integers big-endian)
//!
//! ```text
//! "MCP1"         magic, 4
//! channel        min.channel address, ADDRESS_LEN
//! publisher      identity hash of the publisher, ADDRESS_LEN
//! seq            u64, the publisher's counter in this channel: rises with
//!                every post, never below the wall clock in ms (TASK-405)
//! created_at     u64, unix seconds
//! body           u32 length + `aead::seal` wire under K_ch, suite 0x02,
//!                AAD context = every byte above
//! signature      Ed25519 ‖ ML-DSA-65 of the publisher over
//!                LABEL_POST ‖ SHA-256(every byte above)
//! ```
//!
//! # Posts request (request data of [`POSTS_PATH`])
//!
//! Channel address, `u8 count`, then `count × (publisher hash, u64 last seq
//! seen)`: the cursor.
//!
//! # Bundle (the Resource answering it)
//!
//! `"MCB1"`, `u8 more`, `u16 count`, then `count × (u32 length, post)`.

use min_crypto::aead;
use min_crypto::suite::CryptoSuite;
use min_identity::{PrivateIdentity, ADDRESS_LEN, HYBRID_SIG_LEN};
use min_ratchet::link_upgrade::{SIGNED_LABEL_LEN as LABEL_LEN, SIGNED_MESSAGE_LEN as SIGNED_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::channel::card::{verify_hybrid, ChannelCard, CONTENT_KEY_LEN, MAX_PUBLISHERS};
use crate::channel::readers::{Token, TOKEN_LEN};

/// Magic of post format v1.
const POST_MAGIC: &[u8; 4] = b"MCP1";
/// Magic of bundle format v1.
const BUNDLE_MAGIC: &[u8; 4] = b"MCB1";

/// Domain of the publisher's signature over a post (format 18 of the
/// identity key, pinned by `link_upgrade_signature_domains`).
pub const LABEL_POST: &[u8; LABEL_LEN] = b"min-channel-post-v1/publish-sign";
const HEADER_LEN: usize = POST_MAGIC.len() + 2 * ADDRESS_LEN + 8 + 8;

/// Plaintext ceiling of one post.
pub const MAX_POST_BODY_BYTES: usize = 32 * 1024;
/// Ceiling of one bundle; the rest waits for the next pull.
pub const MAX_BUNDLE_BYTES: usize = 256 * 1024;
/// Entries a cursor holds at most: the channel key and every publisher.
pub const MAX_CURSOR_ENTRIES: usize = MAX_PUBLISHERS + 1;
/// Request path of the posts after a cursor.
pub const POSTS_PATH: &[u8] = b"/posts";

/// Why a post was not built or not accepted.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PostError {
    /// Sealing: the body is longer than [`MAX_POST_BODY_BYTES`]; carries its length.
    #[error("post body is {0} bytes, the ceiling is {MAX_POST_BODY_BYTES}")]
    BodyTooLong(usize),
    /// The bytes do not parse as a post.
    #[error("post is malformed")]
    Malformed,
    /// The post names another channel than the card's.
    #[error("post belongs to another channel")]
    WrongChannel,
    /// The publisher is neither the channel key nor one the card lists.
    #[error("post signer is not a publisher of the channel")]
    NotAPublisher,
    /// The publisher's signature over the post does not verify.
    #[error("post signature does not verify")]
    BadSignature,
    /// The card carries no content key: a private channel needs explicit keys.
    #[error("no content key for this channel")]
    NoContentKey,
    /// None of the keys opens the post body.
    #[error("post body does not decrypt")]
    Decrypt,
}

/// A post whose signature verified and whose body decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelPost {
    /// Identity hash of the publisher whose signature verified.
    pub publisher: [u8; ADDRESS_LEN],
    /// The publisher's counter in this channel: rises with every post.
    pub seq: u64,
    /// Creation time the publisher signed, unix seconds.
    pub created_at: u64,
    /// Decrypted plaintext, at most [`MAX_POST_BODY_BYTES`].
    pub body: Vec<u8>,
}

/// Build a post of `card`'s channel: encrypt `body` under its content key and
/// sign it as `publisher`, which the card must name.
pub fn seal_post(
    card: &ChannelCard,
    publisher: &PrivateIdentity,
    seq: u64,
    created_at: u64,
    body: &[u8],
) -> Result<Vec<u8>, PostError> {
    let key = card.content_key.ok_or(PostError::NoContentKey)?;
    seal_post_with_key(card, &key, publisher, seq, created_at, body)
}

/// [`seal_post`] under an explicit key: the current key of a private
/// channel, which its card does not carry.
pub fn seal_post_with_key(
    card: &ChannelCard,
    key: &[u8; CONTENT_KEY_LEN],
    publisher: &PrivateIdentity,
    seq: u64,
    created_at: u64,
    body: &[u8],
) -> Result<Vec<u8>, PostError> {
    if body.len() > MAX_POST_BODY_BYTES {
        return Err(PostError::BodyTooLong(body.len()));
    }
    let publisher_hash = publisher.hash();
    if card.publisher(&publisher_hash).is_none() {
        return Err(PostError::NotAPublisher);
    }
    let mut post = Vec::with_capacity(HEADER_LEN + 4 + body.len() + 64 + HYBRID_SIG_LEN);
    post.extend_from_slice(POST_MAGIC);
    post.extend_from_slice(&card.destination().hash);
    post.extend_from_slice(&publisher_hash);
    post.extend_from_slice(&seq.to_be_bytes());
    post.extend_from_slice(&created_at.to_be_bytes());
    let sealed = aead::seal(CryptoSuite::XChaChaPqHybrid, key, &post, body);
    post.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
    post.extend_from_slice(&sealed);
    let signature = sign_as_publisher(publisher, &post);
    post.extend_from_slice(&signature);
    Ok(post)
}

/// A post whose header parsed and whose signature verified; the body is
/// still sealed.
struct Verified<'a> {
    header: &'a [u8],
    sealed: &'a [u8],
    publisher: [u8; ADDRESS_LEN],
    seq: u64,
    created_at: u64,
}

fn verify<'a>(bytes: &'a [u8], card: &ChannelCard) -> Result<Verified<'a>, PostError> {
    let signed_len = bytes
        .len()
        .checked_sub(HYBRID_SIG_LEN)
        .ok_or(PostError::Malformed)?;
    let (signed_part, signature) = bytes.split_at(signed_len);
    if signed_part.len() < HEADER_LEN + 4 {
        return Err(PostError::Malformed);
    }
    let (header, rest) = signed_part.split_at(HEADER_LEN);
    if &header[..POST_MAGIC.len()] != POST_MAGIC {
        return Err(PostError::Malformed);
    }
    let field = |at: usize| -> [u8; ADDRESS_LEN] {
        header[at..at + ADDRESS_LEN]
            .try_into()
            .expect("slice of ADDRESS_LEN")
    };
    let channel = field(POST_MAGIC.len());
    let publisher_hash = field(POST_MAGIC.len() + ADDRESS_LEN);
    let at = POST_MAGIC.len() + 2 * ADDRESS_LEN;
    let seq = u64::from_be_bytes(header[at..at + 8].try_into().expect("8 bytes"));
    let created_at = u64::from_be_bytes(header[at + 8..at + 16].try_into().expect("8 bytes"));
    let (len, sealed) = rest.split_at(4);
    let len = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
    if sealed.len() != len {
        return Err(PostError::Malformed);
    }
    if channel != card.destination().hash {
        return Err(PostError::WrongChannel);
    }
    let publisher = card
        .publisher(&publisher_hash)
        .ok_or(PostError::NotAPublisher)?;
    if !verify_hybrid(publisher, &signed(signed_part), signature) {
        return Err(PostError::BadSignature);
    }
    Ok(Verified {
        header,
        sealed,
        publisher: publisher_hash,
        seq,
        created_at,
    })
}

/// Verify a post of `card`'s channel and decrypt it. Never panics: the bytes
/// come from the network.
pub fn open_post(bytes: &[u8], card: &ChannelCard) -> Result<ChannelPost, PostError> {
    let key = card.content_key.ok_or(PostError::NoContentKey)?;
    open_post_with_keys(bytes, card, &[key])
}

/// [`open_post`] under the keys a member of a private channel was granted,
/// newest first; the first that opens the post wins.
pub fn open_post_with_keys(
    bytes: &[u8],
    card: &ChannelCard,
    keys: &[[u8; CONTENT_KEY_LEN]],
) -> Result<ChannelPost, PostError> {
    let post = verify(bytes, card)?;
    let body = keys
        .iter()
        .find_map(|key| aead::open(key, post.header, post.sealed).ok())
        .ok_or(PostError::Decrypt)?;
    Ok(ChannelPost {
        publisher: post.publisher,
        seq: post.seq,
        created_at: post.created_at,
        body,
    })
}

/// Verify the signature of a post of `card`'s channel without opening it:
/// what an archive checks, holding no content key. Returns the publisher and
/// seq.
pub fn verify_post(
    bytes: &[u8],
    card: &ChannelCard,
) -> Result<([u8; ADDRESS_LEN], u64), PostError> {
    verify(bytes, card).map(|post| (post.publisher, post.seq))
}

/// Publisher and seq of a post, unverified: what a host files it under.
pub fn post_position(bytes: &[u8]) -> Option<([u8; ADDRESS_LEN], u64)> {
    if bytes.len() < HEADER_LEN || &bytes[..POST_MAGIC.len()] != POST_MAGIC {
        return None;
    }
    let at = POST_MAGIC.len() + ADDRESS_LEN;
    let publisher = bytes[at..at + ADDRESS_LEN].try_into().ok()?;
    let seq = u64::from_be_bytes(
        bytes[at + ADDRESS_LEN..at + ADDRESS_LEN + 8]
            .try_into()
            .ok()?,
    );
    Some((publisher, seq))
}

/// Last seq a reader saw, per publisher. A publisher missing from it has
/// nothing seen: seqs start above 0.
pub type Cursor = Vec<([u8; ADDRESS_LEN], u64)>;

/// `true` when the cursor has seen `seq` of `publisher`.
pub fn cursor_covers(cursor: &Cursor, publisher: &[u8; ADDRESS_LEN], seq: u64) -> bool {
    cursor
        .iter()
        .any(|(p, last)| p == publisher && seq <= *last)
}

/// Request data of [`POSTS_PATH`]. `None` above [`MAX_CURSOR_ENTRIES`].
pub fn encode_cursor(cursor: &Cursor) -> Option<Vec<u8>> {
    if cursor.len() > MAX_CURSOR_ENTRIES {
        return None;
    }
    let mut out = Vec::with_capacity(1 + cursor.len() * (ADDRESS_LEN + 8));
    out.push(cursor.len() as u8);
    for (publisher, seq) in cursor {
        out.extend_from_slice(publisher);
        out.extend_from_slice(&seq.to_be_bytes());
    }
    Some(out)
}

/// Parse a cursor made by [`encode_cursor`]; `None` on a wrong length or
/// above [`MAX_CURSOR_ENTRIES`].
pub fn decode_cursor(bytes: &[u8]) -> Option<Cursor> {
    let (&count, rest) = bytes.split_first()?;
    let count = usize::from(count);
    if count > MAX_CURSOR_ENTRIES || rest.len() != count * (ADDRESS_LEN + 8) {
        return None;
    }
    Some(
        rest.chunks_exact(ADDRESS_LEN + 8)
            .map(|entry| {
                let (publisher, seq) = entry.split_at(ADDRESS_LEN);
                (
                    publisher.try_into().expect("ADDRESS_LEN"),
                    u64::from_be_bytes(seq.try_into().expect("8 bytes")),
                )
            })
            .collect(),
    )
}

/// Request data of [`POSTS_PATH`]: the channel address, the cursor, then
/// the reader's week token (`CHANNEL-S8`), which the host and an archive
/// count. `None` above [`MAX_CURSOR_ENTRIES`].
pub fn encode_posts_request(
    channel: &[u8; ADDRESS_LEN],
    cursor: &Cursor,
    token: Option<&Token>,
) -> Option<Vec<u8>> {
    let mut out = channel.to_vec();
    out.extend_from_slice(&encode_cursor(cursor)?);
    if let Some(token) = token {
        out.extend_from_slice(token);
    }
    Some(out)
}

/// A decoded [`POSTS_PATH`] request.
pub struct PostsRequest {
    /// The `min.channel` address the reader pulls.
    pub channel: [u8; ADDRESS_LEN],
    /// What the reader has seen; the host answers with the posts after it.
    pub cursor: Cursor,
    /// The reader's week token, when the request carried one.
    pub token: Option<Token>,
}

/// Parse request data made by [`encode_posts_request`]; `None` when it does
/// not parse.
pub fn decode_posts_request(bytes: &[u8]) -> Option<PostsRequest> {
    if bytes.len() < ADDRESS_LEN + 1 {
        return None;
    }
    let (channel, rest) = bytes.split_at(ADDRESS_LEN);
    let cursor_len = 1 + usize::from(rest[0]) * (ADDRESS_LEN + 8);
    if rest.len() < cursor_len {
        return None;
    }
    let (cursor, token) = rest.split_at(cursor_len);
    let token = match token.len() {
        0 => None,
        TOKEN_LEN => Some(token.try_into().ok()?),
        _ => return None,
    };
    Some(PostsRequest {
        channel: channel.try_into().ok()?,
        cursor: decode_cursor(cursor)?,
        token,
    })
}

/// Bundle the posts in order until [`MAX_BUNDLE_BYTES`]; `more` is set when
/// some did not fit.
pub fn encode_bundle<'a>(posts: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    let mut count: u16 = 0;
    let mut more = false;
    for post in posts {
        if body.len() + 4 + post.len() > MAX_BUNDLE_BYTES || count == u16::MAX {
            more = true;
            break;
        }
        body.extend_from_slice(&(post.len() as u32).to_be_bytes());
        body.extend_from_slice(post);
        count += 1;
    }
    let mut out = Vec::with_capacity(BUNDLE_MAGIC.len() + 3 + body.len());
    out.extend_from_slice(BUNDLE_MAGIC);
    out.push(u8::from(more));
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Posts of a bundle and its `more` flag. `None`: not a bundle.
pub fn decode_bundle(bytes: &[u8]) -> Option<(Vec<Vec<u8>>, bool)> {
    let rest = bytes.strip_prefix(BUNDLE_MAGIC.as_slice())?;
    let (&more, rest) = rest.split_first()?;
    if more > 1 || rest.len() < 2 {
        return None;
    }
    let (count, mut rest) = rest.split_at(2);
    let count = u16::from_be_bytes(count.try_into().ok()?);
    let mut posts = Vec::with_capacity(usize::from(count).min(64));
    for _ in 0..count {
        if rest.len() < 4 {
            return None;
        }
        let (len, tail) = rest.split_at(4);
        let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
        if tail.len() < len {
            return None;
        }
        let (post, tail) = tail.split_at(len);
        posts.push(post.to_vec());
        rest = tail;
    }
    rest.is_empty().then_some((posts, more == 1))
}

// One signing site per format: U15 pins it
// (`crates/min-ratchet/tests/link_upgrade_signature_domains.rs`).
fn sign_as_publisher(publisher: &PrivateIdentity, post: &[u8]) -> Vec<u8> {
    let msg = signed(post);
    let mut sig = Vec::with_capacity(HYBRID_SIG_LEN);
    sig.extend_from_slice(&publisher.sign(&msg));
    sig.extend_from_slice(&publisher.mldsa_sign(&msg));
    sig
}

fn signed(content: &[u8]) -> [u8; SIGNED_LEN] {
    let mut msg = [0u8; SIGNED_LEN];
    msg[..LABEL_LEN].copy_from_slice(LABEL_POST);
    msg[LABEL_LEN..].copy_from_slice(&Sha256::digest(content));
    msg
}

#[cfg(test)]
mod tests;
