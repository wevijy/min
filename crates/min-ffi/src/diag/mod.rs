// SPDX-License-Identifier: Apache-2.0
//! TASK-361: the diagnostic journal a user attaches to a bug report.
//!
//! The journal has to find bugs without carrying who the user is or whom
//! they talk to. So nothing personal is written in the first place:
//! - a line keeps a literal message, numbers, and identifiers replaced by
//!   pseudonyms ([`line`]); free text passes only through [`scrub`];
//! - a pseudonym is `HMAC(secret, value)` cut to [`PSEUDONYM_LEN`] bytes. The
//!   secret stays on the device, sealed by the app, and is replaced together
//!   with the journal when the user clears it, so reports from before and
//!   after a clear do not link (TASK-464: sharing no longer clears it);
//! - time is milliseconds since the journal began; the wall clock of an event
//!   is not in the file.
//!
//! The app owns the secret and the journal's start time and hands both to
//! [`diag_start`]; the journal itself is two files in the directory it names
//! ([`journal`]).
//!
//! A pair report (two phones' reports about one chat) renames pseudonyms
//! under a code the two sides share; [`names`] keeps the values that takes.

mod journal;
mod line;
mod names;
mod panic_line;
mod scrub;

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use min_crypto::at_rest::{keyed_digest, DEK_LEN};
use tracing::{Event, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, Layer};
use zeroize::Zeroizing;

use crate::FfiError;

/// The most detailed level the journal takes from `tracing`. `debug` lines
/// of the node run to hundreds a minute (TASK-357) and would push a week out
/// of 2 MiB in hours.
const JOURNAL_LEVEL: LevelFilter = LevelFilter::INFO;

/// Domain of the pseudonym HMAC, so the journal secret names nothing else.
const PSEUDONYM_INFO: &[u8] = b"min-diag-v1/pseudonym";

/// Bytes of the HMAC a pseudonym keeps. Inside one report the pseudonyms
/// only have to tell apart the nodes and links it mentions; the secret,
/// not the length, keeps them from being matched to an address.
const PSEUDONYM_LEN: usize = 4;

/// What a pseudonym starts with, so a reader tells it from a raw hex value.
const PSEUDONYM_MARK: char = '@';

/// Target of the lines the journal writes about itself.
const SELF_TARGET: &str = "min_diag";

/// The journal of this process.
static JOURNAL: Diag = Diag::new();

/// A journal: off until [`Diag::start`].
pub(crate) struct Diag {
    active: RwLock<Option<Arc<Active>>>,
}

struct Active {
    secret: Zeroizing<[u8; DEK_LEN]>,
    epoch_ms: u64,
    writer: journal::Writer,
    names: names::Names,
}

impl Active {
    fn offset_ms(&self) -> u64 {
        now_ms().saturating_sub(self.epoch_ms)
    }

    fn pseudonym(&self, value: &str) -> String {
        let name = pseudonym_of(&self.secret, value);
        if let Some(record) = self.names.note(&name, value, &self.secret) {
            self.writer.push_name(record);
        }
        name
    }

    /// TASK-497: the node bound `link` to `peer`.
    fn bind(&self, link: &str, peer: &str) {
        if let Some(record) = self.names.bind(link, peer, &self.secret) {
            self.writer.push_name(record);
        }
    }

    fn push(&self, line: String) {
        self.writer.push(line, |dropped| {
            line::format_note(
                self.offset_ms(),
                'W',
                SELF_TARGET,
                &format!("journal dropped {dropped} lines, queue full"),
                &|v| self.pseudonym(v),
            )
        });
    }
}

impl Diag {
    pub(crate) const fn new() -> Self {
        Self {
            active: RwLock::new(None),
        }
    }

    /// Start writing to `dir`, replacing a journal already running.
    /// `epoch_ms` is when this journal began, in Unix milliseconds.
    pub(crate) fn start(
        &self,
        dir: &Path,
        secret: [u8; DEK_LEN],
        epoch_ms: u64,
    ) -> std::io::Result<()> {
        self.stop();
        let names = names::Names::load(dir, &secret, |v| pseudonym_of(&secret, v));
        let active = Arc::new(Active {
            secret: Zeroizing::new(secret),
            epoch_ms,
            writer: journal::Writer::start(dir)?,
            names,
        });
        active.push(line::format_note(
            active.offset_ms(),
            'I',
            SELF_TARGET,
            &format!("journal started, version {}", env!("CARGO_PKG_VERSION")),
            &|v| active.pseudonym(v),
        ));
        if let Ok(mut slot) = self.active.write() {
            *slot = Some(active);
        }
        Ok(())
    }

    /// Stop writing; what was queued reaches the disk first.
    pub(crate) fn stop(&self) {
        let old = self.active.write().ok().and_then(|mut slot| slot.take());
        if let Some(old) = old {
            old.writer.stop();
        }
    }

    /// The journal in `dir`, everything written so far included.
    pub(crate) fn export(&self, dir: &Path) -> std::io::Result<String> {
        if let Some(active) = self.active() {
            active.writer.flush();
        }
        journal::read_all(dir)
    }

    /// [`Self::export`] with the pseudonyms of `peer` (lowercase hex) and of
    /// the Links bound to it renamed under the pair `code`, so the peer's
    /// report, renamed under the same code, names them alike; every other
    /// name stays private (TASK-497). Without a running journal the names
    /// are not known: nothing is renamed.
    pub(crate) fn export_paired(
        &self,
        dir: &Path,
        code: &[u8],
        peer: &str,
    ) -> std::io::Result<String> {
        let text = self.export(dir)?;
        Ok(match self.active() {
            Some(active) => active
                .names
                .pair(&text, PSEUDONYM_MARK, 2 * PSEUDONYM_LEN, code, peer),
            None => text,
        })
    }

    /// Stop and delete the journal in `dir`.
    pub(crate) fn clear(&self, dir: &Path) -> std::io::Result<()> {
        self.stop();
        journal::remove_all(dir)
    }

    /// A line from outside `tracing`, under the same rules.
    pub(crate) fn note(&self, level: char, target: &str, text: &str) {
        if let Some(active) = self.active() {
            let line = line::format_note(active.offset_ms(), level, target, text, &|v| {
                active.pseudonym(v)
            });
            active.push(line);
        }
    }

    fn record(&self, event: &Event<'_>) {
        if let Some(active) = self.active() {
            let line = line::format_event(event, active.offset_ms(), &|v| active.pseudonym(v));
            active.push(line);
            if event.metadata().target() == min_node::DIAG_PAIR_LINK_TARGET {
                if let Some((link, peer)) = line::link_binding(event) {
                    active.bind(&link, &peer);
                }
            }
        }
    }

    fn active(&self) -> Option<Arc<Active>> {
        self.active.read().ok()?.clone()
    }

    /// The `tracing` layer that feeds this journal.
    pub(crate) fn layer(&'static self) -> DiagLayer {
        DiagLayer { diag: self }
    }
}

/// Feeds `tracing` events into a [`Diag`].
pub struct DiagLayer {
    diag: &'static Diag,
}

impl<S: Subscriber> Layer<S> for DiagLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        self.diag.record(event);
    }
}

fn pseudonym_of(secret: &[u8; DEK_LEN], value: &str) -> String {
    let digest = keyed_digest(secret, PSEUDONYM_INFO, value.as_bytes());
    format!("{PSEUDONYM_MARK}{}", hex::encode(&digest[..PSEUDONYM_LEN]))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn secret_of(secret: Vec<u8>) -> Result<[u8; DEK_LEN], FfiError> {
    <[u8; DEK_LEN]>::try_from(secret.as_slice())
        .map_err(|_| FfiError::InvalidArgument(format!("diag secret must be {DEK_LEN} bytes")))
}

/// The `tracing` layer of this process's journal, for a host that sets up
/// its own subscriber (tests; Android installs it itself).
#[doc(hidden)]
pub fn diag_layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    JOURNAL.layer().with_filter(JOURNAL_LEVEL)
}

/// Start the diagnostic journal in `dir` (the app's `files/logs`).
///
/// `secret` is 32 random bytes the app keeps sealed; it names the
/// pseudonyms. `epoch_unix_ms` is when this journal began; lines carry
/// their offset from it. Both are replaced, with [`diag_clear`], when the
/// user clears the journal.
#[uniffi::export]
pub fn diag_start(dir: String, secret: Vec<u8>, epoch_unix_ms: u64) -> Result<(), FfiError> {
    let secret = secret_of(secret)?;
    crate::init_android_tracing();
    panic_line::install(&JOURNAL);
    JOURNAL
        .start(&PathBuf::from(dir), secret, epoch_unix_ms)
        .map_err(|e| FfiError::Io(format!("diag journal: {e}")))
}

/// Stop the journal; the file stays until [`diag_clear`].
#[uniffi::export]
pub fn diag_stop() {
    JOURNAL.stop();
}

/// The journal in `dir` as text, oldest line first.
#[uniffi::export]
pub fn diag_export(dir: String) -> Result<String, FfiError> {
    JOURNAL
        .export(&PathBuf::from(dir))
        .map_err(|e| FfiError::Io(format!("diag journal: {e}")))
}

/// The journal in `dir` for a pair report with `peer_hash_hex`: its name
/// and those of the Links bound to it renamed under `code`, the code of a
/// [`NodeApi::send_diag_pair`](crate::NodeApi) request or of the peer's;
/// other names stay private (TASK-497). The code itself is not in the text.
#[uniffi::export]
pub fn diag_export_paired(
    dir: String,
    code: Vec<u8>,
    peer_hash_hex: String,
) -> Result<String, FfiError> {
    if code.len() != min_node::DIAG_PAIR_CODE_LEN {
        return Err(FfiError::InvalidArgument(format!(
            "diag pair code must be {} bytes",
            min_node::DIAG_PAIR_CODE_LEN
        )));
    }
    let peer = hex::encode(crate::parse_dest_hash(&peer_hash_hex)?);
    JOURNAL
        .export_paired(&PathBuf::from(dir), &code, &peer)
        .map_err(|e| FfiError::Io(format!("diag journal: {e}")))
}

/// Stop the journal and delete it from `dir`.
#[uniffi::export]
pub fn diag_clear(dir: String) -> Result<(), FfiError> {
    JOURNAL
        .clear(&PathBuf::from(dir))
        .map_err(|e| FfiError::Io(format!("diag journal: {e}")))
}

/// A line from the app side. `level` is one of `E W I D`; `text` is the
/// message template, scrubbed like any other text.
#[uniffi::export]
pub fn diag_note(level: String, tag: String, text: String) {
    let level = level.chars().next().unwrap_or('I');
    JOURNAL.note(level, &tag, &text);
}

#[cfg(test)]
mod scrub_tests;

#[cfg(test)]
mod line_tests;

#[cfg(test)]
mod journal_tests;

#[cfg(test)]
mod lint_tests;

#[cfg(test)]
mod names_tests;

#[cfg(test)]
mod error_text_tests;

#[cfg(test)]
mod panic_line_tests;
