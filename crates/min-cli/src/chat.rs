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

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use min_identity::ADDRESS_LEN;
use min_node::events::FileTransferStatus;
use min_node::file_policy::{FileLimits, INLINE_MAX_BYTES};
use min_node::{NodeCommand, NodeEvent, SendStatus};
use min_store::files::FILE_READ_MAX;
use tokio::sync::mpsc;
use tracing::info;

/// A file's id, as the node and the store name it.
type FileId = [u8; min_lxmf::FILE_REF_ID_LEN];

/// Opens this node's store beside the running node, as `min-ffi` does for
/// every file call; SQLite WAL lets both write.
pub(crate) type StoreOpener = Arc<dyn Fn() -> Result<min_store::Store> + Send + Sync>;

/// What `/help` prints.
const HELP: &str = "\
text            send to the current peer
/to <address>   talk to this address (48 hex)
/file <path>    send a file (the peer pulls it; video of any size)
/voice <path>   send a voice note (an .ogg Opus file, as the phone records)
/help           this list";

/// The limits this peer runs with: every file up to the node's download
/// cap is pulled at once, however slow — nobody is there to tap.
pub(crate) fn cli_file_limits() -> FileLimits {
    let limits = FileLimits::default();
    FileLimits {
        auto_download_bytes: limits.max_download_bytes,
        slow_eta_secs: u64::MAX,
        ..limits
    }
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
    peer: Option<[u8; ADDRESS_LEN]>,
    /// Pulls of a peer's file by this node.
    pulls: HashMap<FileId, Meter>,
    /// Pulls of this node's file by a peer.
    served: HashMap<(FileId, [u8; ADDRESS_LEN]), Meter>,
    sent: u64,
}

impl Chat {
    pub(crate) fn new(
        commands: mpsc::Sender<NodeCommand>,
        open_store: StoreOpener,
        files_dir: PathBuf,
    ) -> Self {
        Self {
            commands,
            open_store,
            files_dir,
            peer: None,
            pulls: HashMap::new(),
            served: HashMap::new(),
            sent: 0,
        }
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
            "/voice" => self.send_voice(Path::new(arg)).await,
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
        if self.peer.is_none() {
            self.peer = Some(from);
            out.push(format!("talking to {} (/to changes it)", hex::encode(from)));
        }
        let mark = if verified { "" } else { " (unverified)" };
        let who = hex::encode(&from[..4]);
        if !content.is_empty() {
            out.push(format!(
                "← {who}{mark}: {}",
                String::from_utf8_lossy(&content)
            ));
        }
        let inline = image
            .map(|(kind, bytes)| (format!("image.{kind}"), bytes))
            .into_iter()
            .chain(files);
        for (name, bytes) in inline {
            let dir = self.files_dir.clone();
            let saved = tokio::task::spawn_blocking(move || save_bytes(&dir, &name, &bytes))
                .await
                .context("save task")??;
            let kind = if voice { "voice" } else { "attachment" };
            out.push(format!("← {who}{mark}: {kind} saved {}", saved.display()));
        }
        if let Some(file_id) = file_id {
            out.push(format!(
                "← {who}{mark}: file {} offered, pulling",
                hex::encode(&file_id[..8])
            ));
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
            FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                self.command(NodeCommand::FileDownload {
                    file_id,
                    accept_slow: true,
                })
                .await?;
                Ok(Vec::new())
            }
            FileTransferStatus::Queued { .. } => Ok(Vec::new()),
            FileTransferStatus::Waiting { retry_in_secs } => {
                info!(file = %short, retry_in_secs, "pull waits for the peer");
                Ok(Vec::new())
            }
            FileTransferStatus::Refused { reason } => {
                self.pulls.remove(&file_id);
                Ok(vec![format!("✗ file {short} refused: {reason:?}")])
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

/// A path in `dir` for `name` that is not taken: the name's last component
/// only, a number added before the extension if needed.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    let name = file_name_of(Path::new(name));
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
