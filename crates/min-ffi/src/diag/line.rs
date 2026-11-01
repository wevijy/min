// SPDX-License-Identifier: Apache-2.0
//! One `tracing` event → one journal line, by the rules of TASK-361:
//!
//! - the message is kept only when it is a literal: [`literal_message`];
//! - numbers and booleans pass as they are;
//! - a string field that is a hex identifier becomes a pseudonym, whatever
//!   its name;
//! - a string field named in [`TEXT_FIELDS`] passes through [`scrub`];
//! - any other string field is dropped, leaving `name=<str>`.
//!
//! Line: `<offset ms> <level> <target>: <message> <name=value>…`.

use std::fmt::{self, Write as _};

use tracing::field::{Field, Visit};
use tracing::{Event, Level};

use super::scrub::{is_hex_identifier, scrub};

/// String fields that carry a description rather than a value: an error, a
/// reason, an outcome. They are kept after [`scrub`]; a field outside this
/// list is a value, and a value that is not a number or an identifier is
/// dropped.
///
/// TASK-464: `event`, `code`, `leg` and `why` carry labels — a node event's
/// variant name, a verdict byte as `0x..`, a client leg's name, a fixed
/// explanation — and reached the journal as `<str>`.
const TEXT_FIELDS: &[&str] = &[
    "error", "err", "reason", "outcome", "kind", "status", "state", "mode", "timeout", "ifname",
    "peer", "addr", "phase", "cause", "verdict", "event", "code", "leg", "why",
];

/// Longest line the journal writes, in bytes; the rest is cut at a char
/// boundary. A line is one event; a longer one is a dump, not an event.
pub(crate) const LINE_MAX: usize = 512;

/// What the message became when it was not a literal.
const NOT_LITERAL: &str = "<fmt>";

/// Format `event` as a journal line at `offset_ms`.
pub(crate) fn format_event(
    event: &Event<'_>,
    offset_ms: u64,
    pseudonym: &dyn Fn(&str) -> String,
) -> String {
    let meta = event.metadata();
    let mut fields = Fields {
        pseudonym,
        message: String::new(),
        rest: String::new(),
    };
    event.record(&mut fields);
    let mut line = format!(
        "{offset_ms} {} {}: {}{}",
        level_letter(meta.level()),
        meta.target(),
        fields.message,
        fields.rest
    );
    cut(&mut line, LINE_MAX);
    line.push('\n');
    line
}

/// A line from outside `tracing` (the Kotlin side, a metrics snapshot),
/// under the same rules: `text` is scrubbed, numbers pass.
pub(crate) fn format_note(
    offset_ms: u64,
    level: char,
    target: &str,
    text: &str,
    pseudonym: &dyn Fn(&str) -> String,
) -> String {
    let mut line = format!(
        "{offset_ms} {level} {}: {}",
        scrub(target, pseudonym),
        scrub(text, pseudonym)
    );
    cut(&mut line, LINE_MAX);
    line.push('\n');
    line
}

fn level_letter(level: &Level) -> char {
    match *level {
        Level::ERROR => 'E',
        Level::WARN => 'W',
        Level::INFO => 'I',
        Level::DEBUG => 'D',
        Level::TRACE => 'T',
    }
}

fn cut(line: &mut String, max: usize) {
    if line.len() > max {
        let mut at = max;
        while !line.is_char_boundary(at) {
            at -= 1;
        }
        line.truncate(at);
    }
}

/// The message of `value` if it is a literal, else `None`.
///
/// `tracing` hands the message over as `&dyn Debug` of a `fmt::Arguments`,
/// so `Arguments::as_str` is out of reach. Formatting it shows the shape
/// instead: a literal arrives as one piece, while an interpolated message
/// arrives as its literal pieces and its arguments, written separately.
///
/// The one shape this does not see is a message that is a single argument
/// and nothing else (`"{x}"` with a string `x`): it arrives as one piece too.
/// Such messages pass through [`scrub`], and `diag::lint_tests` keeps their
/// list in the source closed.
pub(crate) fn literal_message(value: &dyn fmt::Debug) -> Option<String> {
    let mut pieces = Pieces::default();
    write!(pieces, "{value:?}").ok()?;
    (pieces.count <= 1).then_some(pieces.text)
}

#[derive(Default)]
struct Pieces {
    text: String,
    count: usize,
}

impl fmt::Write for Pieces {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if !s.is_empty() {
            self.count += 1;
            self.text.push_str(s);
        }
        Ok(())
    }
}

struct Fields<'a> {
    pseudonym: &'a dyn Fn(&str) -> String,
    message: String,
    rest: String,
}

impl Fields<'_> {
    fn number(&mut self, field: &Field, value: impl fmt::Display) {
        let _ = write!(self.rest, " {}={value}", field.name());
    }

    fn text(&mut self, field: &Field, value: &str) {
        let name = field.name();
        // `?x` of a string arrives quoted.
        let bare = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        let shown = if is_hex_identifier(bare) {
            (self.pseudonym)(&bare.to_ascii_lowercase())
        } else if bare.parse::<f64>().is_ok() {
            bare.to_string()
        } else if TEXT_FIELDS.contains(&name) {
            scrub(value, self.pseudonym)
        } else {
            "<str>".to_string()
        };
        let _ = write!(self.rest, " {name}={shown}");
    }
}

impl Visit for Fields<'_> {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.number(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.number(field, value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.number(field, value);
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.number(field, value);
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.number(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.number(field, value);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.text(field, value);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.text(field, &value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = match literal_message(value) {
                Some(text) => scrub(&text, self.pseudonym),
                None => NOT_LITERAL.to_string(),
            };
            return;
        }
        self.text(field, &format!("{value:?}"));
    }
}

/// TASK-497: the `link_id` and `peer` of the node's binding line, lowercase,
/// as the journal names them; `None` unless both are hex identifiers.
pub(crate) fn link_binding(event: &Event<'_>) -> Option<(String, String)> {
    let mut binding = Binding::default();
    event.record(&mut binding);
    let (link, peer) = (binding.link?, binding.peer?);
    (is_hex_identifier(&link) && is_hex_identifier(&peer)).then_some((link, peer))
}

#[derive(Default)]
struct Binding {
    link: Option<String>,
    peer: Option<String>,
}

impl Visit for Binding {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let value = format!("{value:?}").to_ascii_lowercase();
        match field.name() {
            "link_id" => self.link = Some(value),
            "peer" => self.peer = Some(value),
            _ => {}
        }
    }
}
