// SPDX-License-Identifier: Apache-2.0
//! The channels of `min.channel` (CHANNEL-S1…S8) for the
//! app — create and host, publish, pull, invite and join, remove a member,
//! archive a post and count readers.
//!
//! The node writes each hosted channel with its key to the store (slice A),
//! so these exports take the channel key from there and hold none. A card to
//! read with comes from the found channels (`channels_discovered`) or, for a
//! channel of this node, from the hosted ones. Every call that reaches the
//! node is answered by a [`crate::NodeEvent`], not by its return value.

use std::sync::Arc;

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::channel::card::{CardDraft, ChannelKind, CONTENT_KEY_LEN};
use min_node::events::NodeCommand as CoreCommand;
use min_store::channel_hosted::HostedRow;
use rand::Rng;

use crate::{current_time_ms, parse_dest_hash, FfiError, NodeApi};

/// A channel this node hosts.
#[derive(uniffi::Record, Debug, Clone)]
pub struct HostedChannelInfo {
    /// The channel's address, hex; pass it to the other `channel_*` calls.
    pub channel_hex: String,
    /// Channel name from its signed card.
    pub name: String,
    /// Channel description from its signed card.
    pub description: String,
    /// `true` = only members read (the card carries no content key);
    /// `false` = anyone holding the card reads.
    pub is_private: bool,
    /// What a link or QR to the channel carries with its address.
    pub card_hash_hex: String,
    /// Posts held for readers.
    pub posts: u32,
}

/// Last seq a reader saw of one publisher; a pull returns what follows.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct ChannelCursorEntry {
    /// Identity hash of the publisher, hex.
    pub publisher_hex: String,
    /// Sequence number of that publisher's last post the reader has.
    pub seq: u64,
}

/// A pulled post that verified against the channel's card.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct PulledChannelPost {
    /// Identity hash of the publisher: the channel key or a listed admin.
    pub publisher_hex: String,
    /// The publisher's sequence number of this post; store the highest one
    /// per publisher as the next pull's cursor.
    pub seq: u64,
    /// Unix seconds, as the publisher stamped it.
    pub created_at_s: u64,
    /// Decrypted post text (UTF-8, lossy).
    pub body: String,
}

impl From<min_node::events::PulledPost> for PulledChannelPost {
    fn from(pulled: min_node::events::PulledPost) -> Self {
        pulled.post.into()
    }
}

impl From<min_node::channel::post::ChannelPost> for PulledChannelPost {
    fn from(post: min_node::channel::post::ChannelPost) -> Self {
        Self {
            publisher_hex: hex::encode(post.publisher),
            seq: post.seq,
            created_at_s: post.created_at,
            body: String::from_utf8_lossy(&post.body).into_owned(),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// Create a channel and host it on the running node: a new channel key,
    /// a card signed by it and the card stamp (`[channels] card_stamp_cost`
    /// of the config), worked out off the async runtime. `as_owner` puts
    /// this identity on the card as its author; without it the channel is not
    /// linked to anyone. Answered by `ChannelHosted` or `ChannelHostRefused`;
    /// returns the channel address.
    pub async fn channel_create(
        &self,
        identity: String,
        name: String,
        description: String,
        is_private: bool,
        as_owner: bool,
    ) -> Result<String, FfiError> {
        let id_path = self.identity_path(&identity)?;
        let dek = self.dek_unlocked()?;
        let stamp_cost = self.load_config().channels.card_stamp_cost;
        let (key, card) = tokio::task::spawn_blocking(move || {
            let owner = if as_owner {
                Some(Self::read_identity_with_dek(&id_path, dek)?)
            } else {
                None
            };
            let key = PrivateIdentity::generate();
            let channel = min_node::channel::card::channel_destination(&key.public()).hash;
            let (kind, content_key) = if is_private {
                (ChannelKind::Private, None)
            } else {
                let mut content_key = [0u8; CONTENT_KEY_LEN];
                rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut content_key);
                (ChannelKind::Public, Some(content_key))
            };
            let card = min_node::channel::card::sign_card(
                &key,
                &CardDraft {
                    kind,
                    issued_at: now_s(),
                    name: &name,
                    description: &description,
                    content_key,
                    publishers_version: 1,
                    publishers: &[],
                    owner: owner.as_ref(),
                    stamp: min_node::channel::card::generate_card_stamp(&channel, stamp_cost),
                },
            )
            .map_err(|e| FfiError::InvalidArgument(e.to_string()))?;
            Ok::<_, FfiError>((key, card))
        })
        .await
        .map_err(|e| FfiError::Io(format!("channel_create join: {e}")))??;
        let channel_hex =
            hex::encode(min_node::channel::card::channel_destination(&key.public()).hash);
        self.dispatch_command(CoreCommand::HostChannel {
            key: Arc::new(key),
            card,
        })
        .await?;
        Ok(channel_hex)
    }

    /// The channels this node hosts, as its store holds them.
    pub fn channels_hosted(&self, identity: String) -> Result<Vec<HostedChannelInfo>, FfiError> {
        let rows = self
            .open_store(&identity)?
            .channel_hosted_list()
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let card = min_node::channel::card::verify_card(&row.card).ok()?;
                Some(HostedChannelInfo {
                    channel_hex: hex::encode(row.channel),
                    name: card.name.clone(),
                    description: card.description.clone(),
                    is_private: card.kind == ChannelKind::Private,
                    card_hash_hex: hex::encode(min_node::channel::card::card_hash(&row.card)),
                    posts: row.posts.len() as u32,
                })
            })
            .collect())
    }

    /// The posts of a channel hosted here, opened from the store: a host
    /// cannot pull from itself. Oldest first; a post that does not open is
    /// left out.
    pub async fn channel_hosted_posts(
        &self,
        identity: String,
        channel_hex: String,
    ) -> Result<Vec<PulledChannelPost>, FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let row = self.hosted_row(&identity, channel).await?;
        let card = min_node::channel::card::verify_card(&row.card)
            .map_err(|e| FfiError::Store(format!("stored card: {e}")))?;
        let keys = match min_node::channel::state::decode(&row.state) {
            Some((_, Some(membership))) => membership.keys(),
            Some((_, None)) => card.content_key.into_iter().collect(),
            None => return Err(FfiError::Store("stored channel state".into())),
        };
        Ok(row
            .posts
            .iter()
            .filter_map(|post| {
                min_node::channel::post::open_post_with_keys(post, &card, &keys).ok()
            })
            .map(Into::into)
            .collect())
    }

    /// Publish `body` to a channel hosted here, signed by the channel key.
    /// Answered by `ChannelPostPublished` or `ChannelPostRefused`.
    pub async fn channel_publish(
        &self,
        identity: String,
        channel_hex: String,
        body: String,
    ) -> Result<(), FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let row = self.hosted_row(&identity, channel).await?;
        let key = Arc::new(PrivateIdentity::from_private_bytes(&row.key));
        self.dispatch_command(CoreCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: key,
            body: body.into_bytes(),
        })
        .await
    }

    /// Pull the posts of a channel past `cursor` from its host, or from the
    /// archive of the propagation node `from_node_hex`. The card to check
    /// them against must be known: fetched, or of a channel hosted here.
    /// Answered by `ChannelPostsPulled` or `ChannelPullFailed`.
    pub async fn channel_pull(
        &self,
        identity: String,
        channel_hex: String,
        cursor: Vec<ChannelCursorEntry>,
        from_node_hex: Option<String>,
    ) -> Result<(), FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let cursor = cursor
            .iter()
            .map(|entry| Ok((parse_dest_hash(&entry.publisher_hex)?, entry.seq)))
            .collect::<Result<_, FfiError>>()?;
        let from = from_node_hex.as_deref().map(parse_dest_hash).transpose()?;
        let card = self.card_of(&identity, channel).await?;
        self.dispatch_command(CoreCommand::PullChannelPosts {
            destination_hash: channel,
            card,
            cursor,
            from,
        })
        .await
    }

    /// Upload the newest post of a channel hosted here to the archive of the
    /// propagation node `node_hex`. Answered by `ChannelPostArchived` or
    /// `ChannelArchiveFailed`.
    pub async fn channel_archive_latest(
        &self,
        identity: String,
        channel_hex: String,
        node_hex: String,
    ) -> Result<(), FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let node = parse_dest_hash(&node_hex)?;
        let mut row = self.hosted_row(&identity, channel).await?;
        let post = row
            .posts
            .pop()
            .ok_or_else(|| FfiError::NotFound(format!("posts of channel {channel_hex}")))?;
        self.dispatch_command(CoreCommand::ArchiveChannelPost {
            destination_hash: channel,
            node,
            post,
        })
        .await
    }

    /// An invite to a private channel hosted here for the person whose
    /// `lxmf.delivery` address is `invitee_hex`, valid for `valid_secs`.
    /// Returns its hex; the app hands it over, the invitee passes it to
    /// [`NodeApi::channel_join`].
    pub async fn channel_invite(
        &self,
        identity: String,
        channel_hex: String,
        invitee_hex: String,
        valid_secs: u64,
    ) -> Result<String, FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let invitee = parse_dest_hash(&invitee_hex)?;
        let row = self.hosted_row(&identity, channel).await?;
        let card = min_node::channel::card::verify_card(&row.card)
            .map_err(|e| FfiError::Store(format!("stored card: {e}")))?;
        let key = PrivateIdentity::from_private_bytes(&row.key);
        let invite = min_node::channel::member::sign_invite(
            &key,
            &card,
            &invitee,
            now_s().saturating_add(valid_secs),
        )
        .map_err(|e| FfiError::InvalidArgument(e.to_string()))?;
        Ok(hex::encode(invite))
    }

    /// Join a private channel with `invite_hex`, or, without it, ask again
    /// for the keys as a member after a rotation. Answered by
    /// `ChannelJoined` or `ChannelJoinFailed`.
    pub async fn channel_join(
        &self,
        identity: String,
        channel_hex: String,
        invite_hex: Option<String>,
    ) -> Result<(), FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let invite = invite_hex
            .map(|h| {
                hex::decode(h.trim())
                    .map_err(|e| FfiError::InvalidArgument(format!("invite not valid hex: {e}")))
            })
            .transpose()?;
        let card = self.card_of(&identity, channel).await?;
        self.dispatch_command(CoreCommand::JoinChannel {
            destination_hash: channel,
            card,
            invite,
        })
        .await
    }

    /// Remove a member (`lxmf.delivery` address) of a private channel hosted
    /// here; the key rotates. Answered by `ChannelKeyRotated` or
    /// `ChannelMemberRemoveFailed`.
    pub async fn channel_remove_member(
        &self,
        channel_hex: String,
        member_hex: String,
    ) -> Result<(), FfiError> {
        let destination_hash = parse_dest_hash(&channel_hex)?;
        let member = parse_dest_hash(&member_hex)?;
        self.dispatch_command(CoreCommand::RemoveChannelMember {
            destination_hash,
            member,
        })
        .await
    }

    /// Count this week's readers of a channel hosted here, first taking the
    /// sketch of the archive node `from_node_hex` if given. Answered by
    /// `ChannelReadersCounted` or `ChannelReadersFailed`.
    pub async fn channel_count_readers(
        &self,
        channel_hex: String,
        from_node_hex: Option<String>,
    ) -> Result<(), FfiError> {
        let destination_hash = parse_dest_hash(&channel_hex)?;
        let from = from_node_hex.as_deref().map(parse_dest_hash).transpose()?;
        self.dispatch_command(CoreCommand::CountChannelReaders {
            destination_hash,
            from,
        })
        .await
    }
}

impl NodeApi {
    /// The stored row of a channel hosted here, read off the async runtime.
    async fn hosted_row(
        &self,
        identity: &str,
        channel: [u8; ADDRESS_LEN],
    ) -> Result<HostedRow, FfiError> {
        let store_path = self.store_path(identity)?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| store.channel_hosted_list())
                .map_err(|e| FfiError::Store(e.to_string()))?
                .into_iter()
                .find(|row| row.channel == channel)
                .ok_or_else(|| {
                    FfiError::NotFound(format!("hosted channel {}", hex::encode(channel)))
                })
        })
        .await
        .map_err(|e| FfiError::Io(format!("hosted_row join: {e}")))?
    }

    /// Card bytes to read `channel` with: a found card, else the card of a
    /// channel hosted here.
    async fn card_of(
        &self,
        identity: &str,
        channel: [u8; ADDRESS_LEN],
    ) -> Result<Vec<u8>, FfiError> {
        let store_path = self.store_path(identity)?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            let store = min_store::Store::open(&store_path, dek)
                .map_err(|e| FfiError::Store(e.to_string()))?;
            let found = store
                .channel_discovered_list()
                .map_err(|e| FfiError::Store(e.to_string()))?
                .into_iter()
                .find(|row| row.channel == channel)
                .and_then(|row| row.card);
            if let Some(card) = found {
                return Ok(card);
            }
            store
                .channel_hosted_list()
                .map_err(|e| FfiError::Store(e.to_string()))?
                .into_iter()
                .find(|row| row.channel == channel)
                .map(|row| row.card)
                .ok_or_else(|| {
                    FfiError::NotFound(format!("card of channel {}", hex::encode(channel)))
                })
        })
        .await
        .map_err(|e| FfiError::Io(format!("card_of join: {e}")))?
    }
}

fn now_s() -> u64 {
    u64::try_from(current_time_ms() / 1000).unwrap_or(0)
}
