// SPDX-License-Identifier: Apache-2.0
//! Where the journal lives: two segment files in the app's log directory,
//! written by one background thread.
//!
//! The writer thread keeps file I/O off the threads that log: a node event
//! is logged from a tokio worker, and a write there would block it. Lines go
//! through a bounded queue; when it is full the line is counted and dropped,
//! and the count is written as its own line once there is room.
//!
//! A segment is closed when it reaches [`SEGMENT_MAX_BYTES`] or spans
//! [`SEGMENT_MAX_AGE_MS`]; the previous segment is then replaced. Two segments
//! keep at most 2 MiB. A segment that holds lines older than [`KEEP_MS`] is
//! deleted instead of kept: when it is closed, and when the journal starts
//! after the app has been away.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::Mutex;
use std::thread::JoinHandle;

use super::names::NAMES;

/// Size at which the current segment is closed.
pub(crate) const SEGMENT_MAX_BYTES: u64 = 1 << 20;

/// Span at which the current segment is closed: half of the seven days the
/// journal keeps, so the older of the two segments ends inside them.
pub(crate) const SEGMENT_MAX_AGE_MS: u64 = 84 * 3_600_000;

/// The age past which no line is kept.
pub(crate) const KEEP_MS: u64 = 2 * SEGMENT_MAX_AGE_MS;

/// Lines waiting for the writer before new ones are dropped.
const QUEUE_LINES: usize = 4096;

/// The segment being written.
pub(crate) const CURRENT: &str = "diag.log";

/// The segment closed before it.
pub(crate) const PREVIOUS: &str = "diag.1.log";

enum Cmd {
    Line(String),
    /// A record for the pseudonym table ([`super::names`]).
    Name(Vec<u8>),
    Flush(SyncSender<()>),
    Stop,
}

/// The queue to the writer thread and the thread itself.
pub(crate) struct Writer {
    tx: SyncSender<Cmd>,
    dropped: AtomicU64,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Writer {
    /// Open the segments in `dir` and start the writer thread.
    pub(crate) fn start(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        remove_stale(dir)?;
        let segments = Segments::open(dir.to_path_buf())?;
        let (tx, rx) = mpsc::sync_channel(QUEUE_LINES);
        let thread = std::thread::Builder::new()
            .name("min-diag".into())
            .spawn(move || run(segments, rx))?;
        Ok(Self {
            tx,
            dropped: AtomicU64::new(0),
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Queue `line`; a full queue drops it and counts the drop. `note` builds
    /// the line that reports earlier drops.
    pub(crate) fn push(&self, line: String, note: impl FnOnce(u64) -> String) {
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 && self.tx.try_send(Cmd::Line(note(dropped))).is_err() {
            self.dropped.fetch_add(dropped, Ordering::Relaxed);
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send(Cmd::Line(line)) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Queue a pseudonym-table record. It waits for room instead of being
    /// dropped: a lost record leaves its name unpaired for the journal's life.
    pub(crate) fn push_name(&self, record: Vec<u8>) {
        let _ = self.tx.send(Cmd::Name(record));
    }

    /// Wait until every queued line is on disk.
    pub(crate) fn flush(&self) {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self.tx.send(Cmd::Flush(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
    }

    /// Write what is queued and end the thread.
    pub(crate) fn stop(&self) {
        let _ = self.tx.send(Cmd::Stop);
        let thread = self.thread.lock().ok().and_then(|mut t| t.take());
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

fn run(mut segments: Segments, rx: Receiver<Cmd>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Line(line) => {
                // A full disk loses log lines, not the app: there is nowhere
                // to report the failure but the journal itself.
                let _ = segments.write(&line);
            }
            Cmd::Name(record) => {
                let _ = segments.write_name(&record);
            }
            Cmd::Flush(done) => {
                let _ = segments.file.flush();
                let _ = done.send(());
            }
            Cmd::Stop => break,
        }
    }
    let _ = segments.file.flush();
}

struct Segments {
    dir: PathBuf,
    file: File,
    size: u64,
    /// Offset of the first line of the current segment.
    start_ms: Option<u64>,
}

impl Segments {
    fn open(dir: PathBuf) -> io::Result<Self> {
        let path = dir.join(CURRENT);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        let start_ms = first_offset(&path);
        Ok(Self {
            dir,
            file,
            size,
            start_ms,
        })
    }

    fn write(&mut self, line: &str) -> io::Result<()> {
        let at = line_offset(line);
        let too_big = self.size + line.len() as u64 > SEGMENT_MAX_BYTES;
        let too_old = matches!((self.start_ms, at), (Some(s), Some(a)) if a.saturating_sub(s) >= SEGMENT_MAX_AGE_MS);
        if self.size > 0 && (too_big || too_old) {
            let stale =
                matches!((self.start_ms, at), (Some(s), Some(a)) if a.saturating_sub(s) >= KEEP_MS);
            self.rotate(stale)?;
        }
        if self.start_ms.is_none() {
            self.start_ms = at;
        }
        self.file.write_all(line.as_bytes())?;
        self.size += line.len() as u64;
        Ok(())
    }

    fn write_name(&mut self, record: &[u8]) -> io::Result<()> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(NAMES))?
            .write_all(record)
    }

    /// Close the current segment; a `stale` one is deleted, not kept.
    fn rotate(&mut self, stale: bool) -> io::Result<()> {
        self.file.flush()?;
        if stale {
            remove_segments(&self.dir)?;
        } else {
            fs::rename(self.dir.join(CURRENT), self.dir.join(PREVIOUS))?;
        }
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(CURRENT))?;
        self.size = 0;
        self.start_ms = None;
        Ok(())
    }
}

/// The offset a journal line starts with.
fn line_offset(line: &str) -> Option<u64> {
    line.split(' ').next()?.parse().ok()
}

fn first_offset(path: &Path) -> Option<u64> {
    let mut first = String::new();
    BufReader::new(File::open(path).ok()?)
        .read_line(&mut first)
        .ok()?;
    line_offset(&first)
}

/// The journal in `dir`, oldest line first.
pub(crate) fn read_all(dir: &Path) -> io::Result<String> {
    let mut text = String::new();
    for name in [PREVIOUS, CURRENT] {
        match fs::read_to_string(dir.join(name)) {
            Ok(part) => text.push_str(&part),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(text)
}

/// Delete the segments in `dir` not written for [`KEEP_MS`].
fn remove_stale(dir: &Path) -> io::Result<()> {
    let keep = std::time::Duration::from_millis(KEEP_MS);
    for name in [PREVIOUS, CURRENT] {
        let path = dir.join(name);
        let Ok(modified) = fs::metadata(&path).and_then(|m| m.modified()) else {
            continue;
        };
        if modified.elapsed().is_ok_and(|age| age >= keep) {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

/// Delete both segments in `dir` and the pseudonym table.
pub(crate) fn remove_all(dir: &Path) -> io::Result<()> {
    remove_segments(dir)?;
    remove_file_if_any(&dir.join(NAMES))
}

/// Delete both segments in `dir`; the pseudonym table stays, since the
/// lines written next may name the nodes it holds.
fn remove_segments(dir: &Path) -> io::Result<()> {
    for name in [PREVIOUS, CURRENT] {
        remove_file_if_any(&dir.join(name))?;
    }
    Ok(())
}

fn remove_file_if_any(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
