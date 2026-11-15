// SPDX-License-Identifier: Apache-2.0
//! TASK-458: the terminal chat of `min run` — the PC as a phone's second
//! contact. Lines typed on stdin go out as messages or commands; what the
//! node reports is printed, files pulled from a peer are saved into a
//! directory, and the rate of every pull is logged.
//!
//! The node does the work, as it does on the phone: `SendLxmf`, `SendFile`
//! (the peer pulls the sealed file from this node), `SendVoice`, and the
//! pull of a referenced file. This module only types the commands and reads
//! the events.
//!
//! What a peer sends is not trusted to be shown or kept as is: its text is
//! printed with terminal control characters escaped ([`printable`]); only a
//! contact (`card-add`, [`crate::contacts`]) whose message verified becomes
//! the peer by writing first, and only a contact's files are saved without
//! `/get` — up to the phone's auto-download threshold.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use min_identity::ADDRESS_LEN;
use min_node::events::FileTransferStatus;
use min_node::file_policy::{FileLimits, DEFAULT_AUTO_DOWNLOAD_BYTES, INLINE_MAX_BYTES};
use min_node::{NodeCommand, NodeEvent, SendStatus};
use min_store::files::{TransferState, FILE_READ_MAX};
use tokio::sync::mpsc;
use tracing::info;

/// A file's id, as the node and the store name it.
type FileId = [u8; min_lxmf::FILE_REF_ID_LEN];

/// Opens this node's store beside the running node, as `min-ffi` does for
/// every file call; SQLite WAL lets both write.
pub(crate) type StoreOpener = Arc<dyn Fn() -> Result<min_store::Store> + Send + Sync>;

/// Mints this node's contact card over its store: the card and the secret
/// of the first contact it carries ([`crate::card::mint_card`]).
pub(crate) type CardMaker = Arc<
    dyn Fn(&min_store::Store) -> Result<(Vec<u8>, min_crypto::rendezvous::RendezvousSecret)>
        + Send
        + Sync,
>;

/// What `/help` prints.
const HELP: &str = "\
text            send to the current peer
/to <address>   talk to this address (48 hex)
/file <path>    send a file (the peer pulls it; video of any size)
/voice <path>   send a voice note (an .ogg Opus file, as the phone records)
/get <file id>  download a file that was offered, not taken at once
/card           print a link to this node's contact card (one use)
/add <link>     take a contact card link in and talk to its owner
/help           this list";

/// A contact's file up to this size is downloaded without `/get`: the
/// phone's own default threshold.
pub(crate) const CONTACT_AUTO_DOWNLOAD_BYTES: u64 = DEFAULT_AUTO_DOWNLOAD_BYTES;

/// The limits this peer runs with. The chat decides per sender
/// ([`Chat::event`]) and taps for it; the node has no "off", and 0 is not
/// one: its gate (`size > auto_download_bytes`) asks of every file but an
/// empty one, which the chat does not save unasked ([`Chat::get`]). 0 is
/// kept over the phone's default so a stranger's file up to 16 MiB is not
/// pulled into the store. The cap on one file stays the phone's.
pub(crate) fn cli_file_limits() -> FileLimits {
    FileLimits {
        auto_download_bytes: 0,
        ..FileLimits::default()
    }
}

/// A peer's text as it may reach the terminal: control characters (C0 but
/// newline and tab, DEL, C1 with CSI `U+009B`) and the bidi overrides are
/// escaped, so a message cannot move the cursor, clear the screen or
/// reorder what is shown; a line it starts is indented, so it cannot pass
/// for a line of the chat.
pub(crate) fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\n  "),
            '\t' => out.push('\t'),
            c if is_display_control(c) => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out
}

/// What [`printable`] escapes and a saved file's name replaces.
fn is_display_control(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Bytes per second of one pull, from the first report of it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Meter {
    started: Instant,
    from: u64,
}

impl Meter {
    pub(crate) fn new(started: Instant, from: u64) -> Self {
        Self { started, from }
    }

    /// Bytes per second over `from..received`; 0 before any time has passed.
    pub(crate) fn rate(&self, received: u64, now: Instant) -> u64 {
        let ms = now.saturating_duration_since(self.started).as_millis();
        let bytes = u128::from(received.saturating_sub(self.from));
        if ms == 0 {
            return 0;
        }
        u64::try_from(bytes * 1000 / ms).unwrap_or(u64::MAX)
    }
}

/// The chat's state between lines and events.
pub(crate) struct Chat {
    commands: mpsc::Sender<NodeCommand>,
    open_store: StoreOpener,
    files_dir: PathBuf,
    /// The `card-add` contacts file ([`crate::contacts`]).
    contacts: PathBuf,
    peer: Option<[u8; ADDRESS_LEN]>,
    /// Files this chat asked for (a contact's at once, or `/get`): the only
    /// ones written into `files_dir` when their pull is done.
    requested: HashSet<FileId>,
    /// Pulls of a peer's file by this node.
    pulls: HashMap<FileId, Meter>,
    /// Pulls of this node's file by a peer.
    served: HashMap<(FileId, [u8; ADDRESS_LEN]), Meter>,
    sent: u64,
    /// `/card`; `None` — this chat hands out no card.
    card: Option<CardMaker>,
    /// This node's address: a card naming it is refused on `/add`.
    own: Option<[u8; ADDRESS_LEN]>,
}

impl Chat {
    pub(crate) fn new(
        commands: mpsc::Sender<NodeCommand>,
        open_store: StoreOpener,
        files_dir: PathBuf,
        contacts: PathBuf,
    ) -> Self {
        Self {
            commands,
            open_store,
            files_dir,
            contacts,
            peer: None,
            requested: HashSet::new(),
            pulls: HashMap::new(),
            served: HashMap::new(),
            sent: 0,
            card: None,
            own: None,
        }
    }

    /// This chat hands out the node's card on `/card`.
    pub(crate) fn with_card(mut self, card: CardMaker, own: [u8; ADDRESS_LEN]) -> Self {
        self.card = Some(card);
        self.own = Some(own);
        self
    }

    /// `/card`: a fresh card, its secret handed to the running node — which
    /// stores it and listens for the first holder at once. `card-show` in
    /// another process writes the store behind the node's back, and the
    /// node hears nobody on that card until it restarts (TASK-595).
    async fn card(&self) -> Result<Vec<String>> {
        let make = self.card.clone().context("this chat hands out no card")?;
        let open = self.open_store.clone();
        let (card, secret) = tokio::task::spawn_blocking(move || make(&open()?))
            .await
            .context("card task")??;
        self.command(NodeCommand::AddCardSecret {
            secret: (*secret).into(),
        })
        .await?;
        Ok(vec![
            "card link (one use; whoever reads it can reach this node):".to_owned(),
            min_node::intro_carrier::link(&card),
        ])
    }

    /// `/add`: take a card link in as `card-add` does, and tell the running
    /// node the pair's secret, so the first message already seeks the
    /// card's owner on the pair's address.
    async fn add(&mut self, link: &str) -> Result<Vec<String>> {
        let own = self.own.context("this chat takes no card in")?;
        let (open, contacts, link) = (
            self.open_store.clone(),
            self.contacts.clone(),
            link.to_owned(),
        );
        let (bound, secret) = tokio::task::spawn_blocking(move || -> Result<_> {
            let store = open()?;
            let bound = crate::card::add_card(&store, &link, min_store::now_ms(), &own)?;
            crate::contacts::remember(&contacts, &bound.dest_hash)?;
            let secret = if bound.pair_secret_set {
                store
                    .rendezvous_get(&bound.dest_hash)?
                    .map(|held| held.current)
            } else {
                None
            };
            Ok((bound, secret))
        })
        .await
        .context("card task")??;
        if let Some(secret) = secret {
            self.command(NodeCommand::SetRendezvousSecretFromCard {
                peer_hash: bound.dest_hash,
                secret: (*secret).into(),
            })
            .await?;
        }
        self.peer = Some(bound.dest_hash);
        Ok(vec![format!(
            "added {} ({}, unverified label); talking to it",
            hex::encode(bound.dest_hash),
            printable(&bound.display_name)
        )])
    }

    /// Hand the node this peer's file limits; queued before the node runs.
    pub(crate) async fn start(&self) -> Result<()> {
        self.command(NodeCommand::SetFileLimits {
            limits: cli_file_limits(),
        })
        .await
    }

    async fn command(&self, command: NodeCommand) -> Result<()> {
        self.commands
            .send(command)
            .await
            .map_err(|_| anyhow::anyhow!("the node has stopped"))
    }

    fn next_send_id(&mut self) -> String {
        self.sent += 1;
        format!("cli-chat-{}-{}", std::process::id(), self.sent)
    }

    /// Tap for `file_id`: the pull runs, however slow, and its file is
    /// saved when done.
    async fn download(&mut self, file_id: FileId) -> Result<()> {
        self.requested.insert(file_id);
        self.command(NodeCommand::FileDownload {
            file_id,
            accept_slow: true,
        })
        .await
    }

    /// `/get`: pull an offered file, or save one the node already holds
    /// (pulled before this run, or before it was asked for).
    async fn get(&mut self, file_id: FileId) -> Result<Vec<String>> {
        let open = self.open_store.clone();
        let done = tokio::task::spawn_blocking(move || -> Result<bool> {
            Ok(open()?
                .file_transfer(&file_id)?
                .is_some_and(|t| t.state == TransferState::Done))
        })
        .await
        .context("file state task")??;
        if done {
            self.requested.insert(file_id);
            return self.pull(file_id, FileTransferStatus::Done).await;
        }
        self.download(file_id).await?;
        Ok(vec![format!("pulling file {}", hex::encode(&file_id[..8]))])
    }

    async fn is_contact(&self, address: [u8; ADDRESS_LEN]) -> Result<bool> {
        let path = self.contacts.clone();
        let contacts = tokio::task::spawn_blocking(move || crate::contacts::load(&path))
            .await
            .context("contacts task")??;
        Ok(contacts.contains(&address))
    }

    /// Size and name of a file a message referred to, as recorded.
    async fn offered(&self, file_id: FileId) -> Result<(u64, String)> {
        let open = self.open_store.clone();
        let info = tokio::task::spawn_blocking(move || -> Result<_> {
            open()?
                .file_info(&file_id)?
                .context("the offered file is not recorded")
        })
        .await
        .context("file info task")??;
        Ok((info.size, info.name))
    }

    fn peer(&self) -> Result<[u8; ADDRESS_LEN]> {
        self.peer
            .context("no peer yet: `/to <address>`, or wait for a message")
    }

    /// One line typed by the user.
    pub(crate) async fn input(&mut self, line: &str) -> Result<Vec<String>> {
        let line = line.trim();
        let (verb, arg) = line.split_once(' ').unwrap_or((line, ""));
        let arg = arg.trim();
        match verb {
            "" => Ok(Vec::new()),
            "/help" => Ok(HELP.lines().map(str::to_owned).collect()),
            "/to" => {
                let peer = parse_address(arg)?;
                self.peer = Some(peer);
                Ok(vec![format!("talking to {}", hex::encode(peer))])
            }
            "/file" => self.send_file(Path::new(arg)).await,
            "/get" => self.get(parse_file_id(arg)?).await,
            "/voice" => self.send_voice(Path::new(arg)).await,
            "/card" => self.card().await,
            "/add" => self.add(arg).await,
            v if v.starts_with('/') => anyhow::bail!("unknown command {v}; /help lists them"),
            _ => {
                let recipient_hash = self.peer()?;
                let send_id = self.next_send_id();
                self.command(NodeCommand::SendLxmf {
                    send_id: send_id.clone(),
                    recipient_hash,
                    title: Vec::new(),
                    content: line.as_bytes().to_vec(),
                    ttl_secs: None,
                    reply_quote: None,
                    reply_to: None,
                    image: None,
                    files: Vec::new(),
                    channel_id_hex: None,
                    rel_from_hex: None,
                })
                .await?;
                Ok(vec![format!("→ [{send_id}] {line}")])
            }
        }
    }

    async fn send_file(&mut self, path: &Path) -> Result<Vec<String>> {
        let recipient_hash = self.peer()?;
        let open = self.open_store.clone();
        let src = path.to_path_buf();
        let (file_id, size) = tokio::task::spawn_blocking(move || import_file(&open, &src))
            .await
            .context("import task")??;
        let send_id = self.next_send_id();
        self.command(NodeCommand::SendFile {
            send_id: send_id.clone(),
            recipient_hash,
            content: Vec::new(),
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            file_id,
        })
        .await?;
        Ok(vec![format!(
            "→ [{send_id}] file {} ({size} B), the peer pulls it",
            path.display()
        )])
    }

    async fn send_voice(&mut self, path: &Path) -> Result<Vec<String>> {
        let recipient_hash = self.peer()?;
        let src = path.to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || std::fs::read(src))
            .await
            .context("read task")?
            .with_context(|| format!("read {}", path.display()))?;
        if bytes.len() as u64 > INLINE_MAX_BYTES {
            anyhow::bail!(
                "a voice note goes inside the message: {} B is over {INLINE_MAX_BYTES} B; \
                 send it with /file",
                bytes.len()
            );
        }
        let name = file_name_of(path);
        let send_id = self.next_send_id();
        let size = bytes.len();
        self.command(NodeCommand::SendVoice {
            send_id: send_id.clone(),
            recipient_hash,
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            name: name.clone(),
            bytes,
        })
        .await?;
        Ok(vec![format!("→ [{send_id}] voice {name} ({size} B)")])
    }

    /// One event of the node.
    pub(crate) async fn event(&mut self, event: NodeEvent) -> Result<Vec<String>> {
        match event {
            NodeEvent::LxmfReceived {
                source_hash,
                content,
                verified,
                image,
                files,
                file_id,
                voice,
                ..
            } => {
                self.received(source_hash, content, verified, image, files, file_id, voice)
                    .await
            }
            NodeEvent::SendReceipt { send_id, status } => {
                Ok(send_status(&send_id, status).into_iter().collect())
            }
            NodeEvent::FileTransfer { file_id, status } => self.pull(file_id, status).await,
            NodeEvent::FilePeerProgress {
                file_id,
                peer,
                received,
                size,
            } => {
                let now = Instant::now();
                let meter = self
                    .served
                    .entry((file_id, peer))
                    .or_insert_with(|| Meter::new(now, received));
                info!(
                    file = %hex::encode(file_id),
                    peer = %hex::encode(peer),
                    received,
                    size,
                    bytes_per_sec = meter.rate(received, now),
                    "peer pull rate"
                );
                Ok(Vec::new())
            }
            NodeEvent::FileDownloadedByPeer { file_id, peer } => {
                self.served.remove(&(file_id, peer));
                Ok(vec![format!(
                    "✓ {} downloaded file {}",
                    hex::encode(&peer[..4]),
                    hex::encode(&file_id[..8])
                )])
            }
            _ => Ok(Vec::new()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn received(
        &mut self,
        from: [u8; ADDRESS_LEN],
        content: Vec<u8>,
        verified: bool,
        image: Option<(String, Vec<u8>)>,
        files: Vec<(String, Vec<u8>)>,
        file_id: Option<FileId>,
        voice: bool,
    ) -> Result<Vec<String>> {
        let mut out = Vec::new();
        // An unverified message names any address it likes: it is nobody's.
        let contact = verified && self.is_contact(from).await?;
        if self.peer.is_none() && contact {
            self.peer = Some(from);
            out.push(format!("talking to {} (/to changes it)", hex::encode(from)));
        }
        let mark = match (verified, contact) {
            (false, _) => " (unverified)",
            (true, false) => " (not a contact)",
            (true, true) => "",
        };
        let who = hex::encode(&from[..4]);
        if !content.is_empty() {
            out.push(format!(
                "← {who}{mark}: {}",
                printable(&String::from_utf8_lossy(&content))
            ));
        }
        let inline = image
            .map(|(kind, bytes)| (format!("image.{kind}"), bytes))
            .into_iter()
            .chain(files);
        let kind = if voice { "voice" } else { "attachment" };
        for (name, bytes) in inline {
            if !contact {
                out.push(format!(
                    "← {who}{mark}: {kind} {} ({} B) not saved: not a contact",
                    printable(&name),
                    bytes.len()
                ));
                continue;
            }
            let dir = self.files_dir.clone();
            let saved = tokio::task::spawn_blocking(move || save_bytes(&dir, &name, &bytes))
                .await
                .context("save task")??;
            out.push(format!("← {who}{mark}: {kind} saved {}", saved.display()));
        }
        if let Some(file_id) = file_id {
            let (size, name) = self.offered(file_id).await?;
            let (short, name) = (hex::encode(&file_id[..8]), printable(&name));
            if contact && size <= CONTACT_AUTO_DOWNLOAD_BYTES {
                self.download(file_id).await?;
                out.push(format!(
                    "← {who}{mark}: file {short} {name} ({size} B) offered, pulling"
                ));
            } else {
                out.push(format!(
                    "← {who}{mark}: file {short} {name} ({size} B) offered: /get {} to download",
                    hex::encode(file_id)
                ));
            }
        }
        if !contact && self.peer != Some(from) {
            out.push(format!("  from {}: /to it to reply", hex::encode(from)));
        }
        Ok(out)
    }

    async fn pull(&mut self, file_id: FileId, status: FileTransferStatus) -> Result<Vec<String>> {
        let short = hex::encode(&file_id[..8]);
        let now = Instant::now();
        match status {
            FileTransferStatus::Connecting { received, .. } => {
                self.pulls
                    .entry(file_id)
                    .or_insert_with(|| Meter::new(now, received));
                Ok(Vec::new())
            }
            FileTransferStatus::Progress { received, size, .. } => {
                let meter = self
                    .pulls
                    .entry(file_id)
                    .or_insert_with(|| Meter::new(now, received));
                info!(
                    file = %short,
                    received,
                    size,
                    bytes_per_sec = meter.rate(received, now),
                    "pull rate"
                );
                Ok(Vec::new())
            }
            // The message's line already said whether it is pulled or how
            // to pull it; the node asks of every file, it downloads none
            // by itself.
            FileTransferStatus::AskToDownload => Ok(Vec::new()),
            FileTransferStatus::AskSlow { eta_secs } => Ok(vec![format!(
                "file {short} is slow (about {eta_secs} s left): /get {} to go on",
                hex::encode(file_id)
            )]),
            FileTransferStatus::Queued { .. } => Ok(Vec::new()),
            FileTransferStatus::Waiting { retry_in_secs } => {
                info!(file = %short, retry_in_secs, "pull waits for the peer");
                Ok(Vec::new())
            }
            FileTransferStatus::Refused { reason } => {
                self.pulls.remove(&file_id);
                Ok(vec![format!("✗ file {short} refused: {reason:?}")])
            }
            // Only what this chat asked for reaches `files_dir`: the node's
            // gate lets an empty file through unasked (`size > 0` is false).
            FileTransferStatus::Done if !self.requested.remove(&file_id) => {
                self.pulls.remove(&file_id);
                Ok(vec![format!(
                    "file {short} came in unasked, not saved: /get {} saves it",
                    hex::encode(file_id)
                )])
            }
            FileTransferStatus::Done => {
                let open = self.open_store.clone();
                let dir = self.files_dir.clone();
                let (path, size) =
                    tokio::task::spawn_blocking(move || export_file(&open, &file_id, &dir))
                        .await
                        .context("export task")??;
                let rate = self
                    .pulls
                    .remove(&file_id)
                    .map(|m| m.rate(size, now))
                    .unwrap_or(0);
                info!(file = %short, size, bytes_per_sec = rate, "pull done");
                Ok(vec![format!(
                    "← file saved {} ({size} B, {rate} B/s)",
                    path.display()
                )])
            }
        }
    }
}

/// What the user is told of a send: the outcomes, not every step.
fn send_status(send_id: &str, status: SendStatus) -> Option<String> {
    match status {
        SendStatus::Delivered {
            kind: min_packet::ProofKind::Lxmf,
        } => Some(format!("✓ [{send_id}] delivered")),
        SendStatus::StoredOnNode => Some(format!("✓ [{send_id}] stored on the node")),
        SendStatus::WaitingForPeer => Some(format!("… [{send_id}] waiting for the peer")),
        SendStatus::Failed { reason } => Some(format!("✗ [{send_id}] failed: {reason}")),
        _ => None,
    }
}

/// An address typed after `/to`.
fn parse_address(raw: &str) -> Result<[u8; ADDRESS_LEN]> {
    let bytes = hex::decode(raw).context("the address is not hex")?;
    <[u8; ADDRESS_LEN]>::try_from(bytes.as_slice()).map_err(|_| {
        anyhow::anyhow!(
            "the address is {ADDRESS_LEN} bytes ({} hex), got {}",
            ADDRESS_LEN * 2,
            bytes.len()
        )
    })
}

/// A file id typed after `/get`, as the offer line prints it.
fn parse_file_id(raw: &str) -> Result<FileId> {
    let bytes = hex::decode(raw).context("the file id is not hex")?;
    FileId::try_from(bytes.as_slice()).map_err(|_| {
        anyhow::anyhow!(
            "the file id is {} hex, got {}",
            min_lxmf::FILE_REF_ID_LEN * 2,
            raw.len()
        )
    })
}

/// The last component of a path, which is all a peer is told.
fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into())
}

/// The type a phone needs to open a file, by its extension; the sender
/// states it, nobody sniffs the bytes.
pub(crate) fn mime_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "mov" => "video/quicktime",
        "3gp" => "video/3gpp",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ogg" | "opus" => "audio/ogg",
        "m4a" => "audio/mp4",
        "mp3" => "audio/mpeg",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Seal `src` into the store's files and record it, streaming: two chunks
/// in memory whatever the size. Blocking.
pub(crate) fn import_file(open: &StoreOpener, src: &Path) -> Result<(FileId, u64)> {
    let file = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
    let store = open()?;
    let sealed = min_store::files::seal_into_dir(&store.files_dir()?, file)
        .with_context(|| format!("seal {}", src.display()))?;
    store.file_insert(
        &sealed,
        &file_name_of(src),
        mime_for(src),
        min_store::now_ms(),
    )?;
    Ok((sealed.file_id, sealed.size))
}

/// A path in `dir` for a peer's `name` that is not taken: the name's last
/// component only, control characters replaced, a number added before the
/// extension if needed.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    let name: String = file_name_of(Path::new(name))
        .chars()
        .map(|c| if is_display_control(c) { '_' } else { c })
        .collect();
    let candidate = dir.join(&name);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_owned(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    (1..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .expect("an unbounded range finds a free name")
}

/// Save an attachment that came inside a message into `dir`. Blocking.
fn save_bytes(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("mkdir {}", dir.display()))?;
    let path = free_path(dir, name);
    std::fs::write(&path, bytes).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

/// Write a pulled file's plaintext into `dir`, `FILE_READ_MAX` at a time.
/// Blocking.
pub(crate) fn export_file(
    open: &StoreOpener,
    file_id: &FileId,
    dir: &Path,
) -> Result<(PathBuf, u64)> {
    use std::io::Write;
    let store = open()?;
    let info = store
        .file_info(file_id)?
        .with_context(|| format!("no file {}", hex::encode(file_id)))?;
    std::fs::create_dir_all(dir).with_context(|| format!("mkdir {}", dir.display()))?;
    let path = free_path(dir, &info.name);
    let mut out = std::io::BufWriter::new(
        std::fs::File::create(&path).with_context(|| format!("create {}", path.display()))?,
    );
    let mut offset = 0;
    while offset < info.size {
        let len = FILE_READ_MAX.min(info.size - offset);
        out.write_all(&store.file_read(file_id, offset, len)?)?;
        offset += len;
    }
    out.flush()?;
    Ok((path, info.size))
}

/// Lines typed on stdin. A thread of its own: the read blocks, and the
/// runtime is not built with `io-std`. The channel closes at EOF.
pub(crate) fn stdin_lines() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// Drive the chat until the node's events end, handing every line for the
/// user to `out`. Input that ends (EOF) leaves the node running and
/// printing.
pub(crate) async fn run(
    mut chat: Chat,
    mut events: mpsc::Receiver<NodeEvent>,
    mut input: mpsc::Receiver<String>,
    mut out: impl FnMut(&str),
) {
    let mut input_open = true;
    loop {
        let lines = tokio::select! {
            line = input.recv(), if input_open => match line {
                Some(line) => chat.input(&line).await,
                None => {
                    input_open = false;
                    continue;
                }
            },
            event = events.recv() => match event {
                Some(event) => chat.event(event).await,
                None => break,
            },
        };
        match lines {
            Ok(lines) => lines.iter().for_each(|l| out(l)),
            Err(e) => out(&format!("error: {e:#}")),
        }
    }
}

#[cfg(test)]
mod tests;
