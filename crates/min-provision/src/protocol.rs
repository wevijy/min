// SPDX-License-Identifier: Apache-2.0
//! The lines `install.sh --machine` prints (plan §3). Pure: bytes in, checked
//! values out. Everything here was written by a server that may be hostile.

use crate::{ProvisionError, Role};

const VERSION_LINE: &str = "min-node 1";
/// Longer than any line of ours: a link with its keys is under 1 KB.
const LINE_MAX: usize = 4096;
/// The installer has five topics.
const ADVICE_MAX: usize = 16;
const LINK_PREFIX: &str = "min://node?";
/// What a QR of the app still carries.
const LINK_MAX: usize = 2048;

/// Where the installation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Connecting and agreeing on keys.
    Connect,
    /// Logging in.
    Login,
    /// Looking at the system and becoming root.
    Prepare,
    /// The server downloads the node.
    Download,
    /// The signature and the checksum.
    Verify,
    /// The node starts.
    Start,
    /// Its port is opened in the server's firewall.
    Firewall,
}

/// What a piece of advice is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    /// SSH lets in by key only.
    SshKeyOnly,
    /// Password guessing is blocked.
    GuessingBlocked,
    /// A firewall is on.
    Firewall,
    /// Security updates install themselves.
    Updates,
    /// No update waits for a reboot.
    NoRebootPending,
}

/// The server's package manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    /// Debian, Ubuntu.
    Apt,
    /// Fedora, RHEL and theirs.
    Dnf,
}

/// One point of the server's protection. The words and the commands are the
/// caller's: a server must not suggest what the person should run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advice {
    /// What it is about.
    pub topic: Topic,
    /// Whether the point holds; `None` — the installer could not tell.
    pub good: Option<bool>,
    /// For the command that fixes it.
    pub package_manager: Option<PackageManager>,
    /// Must be let in before a firewall is turned on.
    pub ssh_port: Option<u16>,
    /// Must be let in before a firewall is turned on.
    pub node_port: Option<u16>,
}

/// A node on the server.
#[derive(Clone, PartialEq, Eq)]
pub struct Installed {
    /// `min://node?…`; of the expected shape only — parse it before use.
    pub link: String,
    /// The node was there before.
    pub already: bool,
    /// The role of a node that was there before, when it says one.
    pub role: Option<Role>,
    /// How well the server is protected.
    pub advice: Vec<Advice>,
}

impl std::fmt::Debug for Installed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Installed")
            .field("link", &"<redacted>")
            .field("already", &self.already)
            .field("advice", &self.advice)
            .finish()
    }
}

/// Cuts a byte stream into lines of at most [`LINE_MAX`].
#[derive(Default)]
pub(crate) struct Lines(Vec<u8>);

impl Lines {
    pub(crate) fn feed(&mut self, data: &[u8]) -> Result<Vec<String>, ProvisionError> {
        let mut out = Vec::new();
        for &byte in data {
            if byte == b'\n' {
                out.push(String::from_utf8_lossy(&self.0).into_owned());
                self.0.clear();
            } else if self.0.len() == LINE_MAX {
                return Err(ProvisionError::BadAnswer);
            } else {
                self.0.push(byte);
            }
        }
        Ok(out)
    }
}

/// What the installer has said so far.
#[derive(Default)]
pub(crate) struct Transcript {
    started: bool,
    already: bool,
    role: Option<Role>,
    link: Option<String>,
    advice: Vec<Advice>,
    end: Option<Result<(), ProvisionError>>,
}

impl Transcript {
    /// Takes one line; a step is handed back for the person.
    pub(crate) fn line(&mut self, line: &str) -> Result<Option<Step>, ProvisionError> {
        let bad = Err(ProvisionError::BadAnswer);
        if !self.started {
            self.started = line == VERSION_LINE;
            return if self.started { Ok(None) } else { bad };
        }
        if self.end.is_some() {
            return bad;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "step" => {
                return match rest {
                    "download" => Ok(Some(Step::Download)),
                    "verify" => Ok(Some(Step::Verify)),
                    "start" => Ok(Some(Step::Start)),
                    "firewall" => Ok(Some(Step::Firewall)),
                    _ => bad,
                }
            }
            "already" if !self.already => {
                self.already = true;
                self.role = Role::parse(rest);
            }
            "link" if self.link.is_none() && is_link(rest) => self.link = Some(rest.to_owned()),
            "advice" if self.advice.len() < ADVICE_MAX => self.advice.extend(parse_advice(rest)),
            "done" if rest.is_empty() => self.end = Some(Ok(())),
            "error" => self.end = Some(Err(failure(rest))),
            _ => return bad,
        }
        Ok(None)
    }

    /// The verdict once the command is over; `clean` — it left with status 0.
    pub(crate) fn finish(self, clean: bool) -> Result<Installed, ProvisionError> {
        match (self.end, self.link) {
            (Some(Err(kind)), _) => Err(kind),
            (Some(Ok(())), Some(link)) if clean => Ok(Installed {
                link,
                already: self.already,
                role: self.role,
                advice: self.advice,
            }),
            _ => Err(ProvisionError::BadAnswer),
        }
    }
}

fn is_link(text: &str) -> bool {
    text.len() <= LINK_MAX
        && text.strip_prefix(LINK_PREFIX).is_some_and(|query| {
            !query.is_empty()
                && query
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "[].,_~%&=:+-".contains(c))
        })
}

/// The installer's name of a reason (`die … NAME` in `install.sh`).
fn failure(name: &str) -> ProvisionError {
    match name {
        "root" => ProvisionError::SudoRefused,
        "systemd" | "arch" | "no-tool" | "does-not-run" => ProvisionError::Unsupported,
        "no-release" => ProvisionError::NoRelease,
        "download" => ProvisionError::DownloadFailed,
        "checksum" | "signature" | "old-release" => ProvisionError::BadRelease,
        "start" => ProvisionError::NodeDidNotStart,
        "busy" => ProvisionError::Busy,
        _ => ProvisionError::InstallFailed,
    }
}

/// `NAME STATE [k=v …]`; an unknown name or state is left out.
fn parse_advice(text: &str) -> Option<Advice> {
    let mut words = text.split(' ');
    let (topic, good) = match (words.next()?, words.next()?) {
        ("ssh", "key") => (Topic::SshKeyOnly, Some(true)),
        ("ssh", "password") => (Topic::SshKeyOnly, Some(false)),
        ("ssh", "unknown") => (Topic::SshKeyOnly, None),
        ("guessing", "blocked") => (Topic::GuessingBlocked, Some(true)),
        ("guessing", "open") => (Topic::GuessingBlocked, Some(false)),
        ("firewall", "on") => (Topic::Firewall, Some(true)),
        ("firewall", "off") => (Topic::Firewall, Some(false)),
        ("updates", "auto") => (Topic::Updates, Some(true)),
        ("updates", "manual") => (Topic::Updates, Some(false)),
        ("reboot", "needed") => (Topic::NoRebootPending, Some(false)),
        _ => return None,
    };
    let mut advice = Advice {
        topic,
        good,
        package_manager: None,
        ssh_port: None,
        node_port: None,
    };
    let port = |v: &str| v.parse::<u16>().ok().filter(|p| *p != 0);
    for (key, value) in words.filter_map(|w| w.split_once('=')) {
        match (key, value) {
            ("pkg", "apt") => advice.package_manager = Some(PackageManager::Apt),
            ("pkg", "dnf") => advice.package_manager = Some(PackageManager::Dnf),
            ("ssh_port", v) => advice.ssh_port = port(v),
            ("node_port", v) => advice.node_port = port(v),
            _ => {}
        }
    }
    Some(advice)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "min://node?h=203.0.113.7&p=7001&w=t1.ab.1-2&k=cd";

    fn read(text: &str) -> Result<Installed, ProvisionError> {
        let mut transcript = Transcript::default();
        for line in Lines::default().feed(text.as_bytes())? {
            transcript.line(&line)?;
        }
        transcript.finish(true)
    }

    #[test]
    fn an_installation_is_read() {
        let done = read(&format!(
            "min-node 1\nstep download\nstep verify\nstep start\nstep firewall\nlink {LINK}\n\
             advice ssh password\nadvice firewall off pkg=apt ssh_port=22 node_port=7001\n\
             advice tomorrow yes\nadvice reboot needed\ndone\n"
        ))
        .unwrap();
        assert_eq!((done.link.as_str(), done.already), (LINK, false));
        assert_eq!(done.advice.len(), 3);
        assert_eq!(done.advice[1].ssh_port, Some(22));
        assert_eq!(done.advice[1].node_port, Some(7001));
        assert_eq!(done.advice[1].package_manager, Some(PackageManager::Apt));
    }

    #[test]
    fn a_node_already_there_keeps_its_role() {
        let done = read(&format!(
            "min-node 1\nalready mail\nlink {LINK}\nadvice ssh key\ndone\n"
        ))
        .unwrap();
        assert!(done.already);
        assert_eq!(done.role, Some(Role::Mail));
    }

    /// The third word of every `die EN RU [NAME]` of the installer.
    fn reasons(script: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (at, _) in script.match_indices("die \"") {
            let mut rest = script[at + 4..].chars().peekable();
            for _ in 0..2 {
                while rest.next_if(|c| c.is_whitespace() || *c == '\\').is_some() {}
                assert_eq!(rest.next(), Some('"'), "a call of another shape");
                while let Some(c) = rest.next() {
                    match c {
                        '\\' => drop(rest.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            while rest.next_if_eq(&' ').is_some() {}
            let word = |c: &char| c.is_ascii_lowercase() || *c == '-';
            out.push(std::iter::from_fn(|| rest.next_if(word)).collect());
        }
        out
    }

    #[test]
    fn every_reason_of_the_installer_has_a_kind() {
        let mut names = reasons(crate::remote::INSTALLER);
        let calls = names.len();
        names.sort();
        names.dedup();
        // Without a name; the first three mean a mistake of ours.
        let unnamed: Vec<&str> = names
            .iter()
            .map(String::as_str)
            .filter(|n| failure(n) == ProvisionError::InstallFailed)
            .collect();
        assert_eq!(unnamed, ["", "needs-host", "not-installed", "usage"]);
        assert_eq!((calls > 30, names.len()), (true, 16), "{names:?}");
    }

    #[test]
    fn a_hostile_answer_is_refused() {
        let long = "x".repeat(LINE_MAX + 1);
        let bell = LINK.replace("7001", "70\u{7}01");
        for text in [
            "hello\n".to_owned(),
            "min-node 2\ndone\n".to_owned(),
            "min-node 1\ndone\n".to_owned(),
            format!("min-node 1\nlink {LINK}\n"),
            format!("min-node 1\nlink {LINK}\nlink {LINK}\ndone\n"),
            format!("min-node 1\nlink {LINK}\ndone\nlink {LINK}\n"),
            format!("min-node 1\nlink {bell}\ndone\n"),
            format!("min-node 1\nlink https://example.org/{LINK}\ndone\n"),
            "min-node 1\nstep dance\n".to_owned(),
            format!("min-node 1\n{long}\n"),
            format!("min-node 1\n{}", "advice ssh key\n".repeat(ADVICE_MAX + 1)),
        ] {
            let start: String = text.chars().take(60).collect();
            assert_eq!(read(&text), Err(ProvisionError::BadAnswer), "{start}");
        }
        assert!(read(&format!("min-node 1\nlink {LINK}\ndone\n")).is_ok());
    }
}
