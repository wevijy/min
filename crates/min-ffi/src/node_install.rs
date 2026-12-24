// SPDX-License-Identifier: Apache-2.0
//! TASK-877: put a node on the person's own server over SSH. The work is in
//! `min-provision`; here are its types for the foreign side and the last check
//! of the link, by the same parser a QR goes through.

use std::net::IpAddr;
use std::sync::Arc;

use min_provision as provision;
use min_provision::{ProvisionError, Secret};
use tokio_util::sync::CancellationToken;

use crate::node_link::parse_node_link_roads;

/// Why a node was not installed: a kind for the app to word. It carries no
/// text of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum NodeInstallError {
    /// The address, login or port cannot be one.
    #[error("bad request")]
    BadRequest,
    /// Nothing answers at the address.
    #[error("unreachable")]
    Unreachable,
    /// Something answers, but not SSH.
    #[error("not ssh")]
    NotSsh,
    /// No post-quantum key exchange; nothing was sent. The person may allow a
    /// classical one.
    #[error("no post-quantum key exchange")]
    NoPostQuantum,
    /// Another host key than the confirmed one; nothing was sent.
    #[error("host key changed")]
    HostKeyChanged,
    /// The password was refused, or root may not log in by password.
    #[error("wrong password")]
    WrongPassword,
    /// The server takes keys only.
    #[error("password login off")]
    PasswordLoginOff,
    /// The server does not know the key.
    #[error("key rejected")]
    KeyRejected,
    /// Not a private key.
    #[error("key unreadable")]
    KeyUnreadable,
    /// The key's passphrase is missing or wrong.
    #[error("key needs passphrase")]
    KeyNeedsPassphrase,
    /// Another factor is asked for.
    #[error("more auth needed")]
    MoreAuthNeeded,
    /// The password has to be changed first.
    #[error("password expired")]
    PasswordExpired,
    /// `sudo` needs a password.
    #[error("sudo password needed")]
    SudoPasswordNeeded,
    /// `sudo` refused the password.
    #[error("sudo wrong password")]
    SudoWrongPassword,
    /// The login may not become root.
    #[error("sudo refused")]
    SudoRefused,
    /// Not a Linux with systemd, or another processor.
    #[error("unsupported system")]
    Unsupported,
    /// No published builds yet.
    #[error("no release")]
    NoRelease,
    /// The server could not download the node.
    #[error("download failed")]
    DownloadFailed,
    /// The build failed its check.
    #[error("bad release")]
    BadRelease,
    /// The node did not start.
    #[error("node did not start")]
    NodeDidNotStart,
    /// Another installation is running there.
    #[error("busy")]
    Busy,
    /// The installer failed for another reason.
    #[error("install failed")]
    InstallFailed,
    /// The connection was cut; the installation goes on without us, so a
    /// repeat takes the link.
    #[error("disconnected")]
    Disconnected,
    /// No answer in time.
    #[error("timed out")]
    TimedOut,
    /// The answer makes no sense.
    #[error("bad answer")]
    BadAnswer,
    /// [`NodeInstaller::cancel`] was called.
    #[error("cancelled")]
    Cancelled,
}

impl From<ProvisionError> for NodeInstallError {
    fn from(kind: ProvisionError) -> Self {
        match kind {
            ProvisionError::BadRequest => Self::BadRequest,
            ProvisionError::Unreachable => Self::Unreachable,
            ProvisionError::NotSsh => Self::NotSsh,
            ProvisionError::NoPostQuantum => Self::NoPostQuantum,
            ProvisionError::HostKeyChanged => Self::HostKeyChanged,
            ProvisionError::WrongPassword => Self::WrongPassword,
            ProvisionError::PasswordLoginOff => Self::PasswordLoginOff,
            ProvisionError::KeyRejected => Self::KeyRejected,
            ProvisionError::KeyUnreadable => Self::KeyUnreadable,
            ProvisionError::KeyNeedsPassphrase => Self::KeyNeedsPassphrase,
            ProvisionError::MoreAuthNeeded => Self::MoreAuthNeeded,
            ProvisionError::PasswordExpired => Self::PasswordExpired,
            ProvisionError::SudoPasswordNeeded => Self::SudoPasswordNeeded,
            ProvisionError::SudoWrongPassword => Self::SudoWrongPassword,
            ProvisionError::SudoRefused => Self::SudoRefused,
            ProvisionError::Unsupported => Self::Unsupported,
            ProvisionError::NoRelease => Self::NoRelease,
            ProvisionError::DownloadFailed => Self::DownloadFailed,
            ProvisionError::BadRelease => Self::BadRelease,
            ProvisionError::NodeDidNotStart => Self::NodeDidNotStart,
            ProvisionError::Busy => Self::Busy,
            ProvisionError::InstallFailed => Self::InstallFailed,
            ProvisionError::Disconnected => Self::Disconnected,
            ProvisionError::TimedOut => Self::TimedOut,
            ProvisionError::BadAnswer => Self::BadAnswer,
            ProvisionError::Cancelled => Self::Cancelled,
        }
    }
}

/// The host key of a server and how the session keys were agreed.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct NodeServerKey {
    /// `SHA256:…`, as `ssh` and the hosting panels print it.
    pub fingerprint: String,
    /// `ssh-ed25519` and the like.
    pub algorithm: String,
    /// The negotiated key exchange.
    pub key_exchange: String,
    /// Whether it has a post-quantum half.
    pub post_quantum: bool,
}

/// How to log in. Not kept anywhere after the installation.
#[derive(uniffi::Enum)]
pub enum NodeServerLogin {
    /// By password.
    Password {
        /// The password.
        password: String,
    },
    /// By private key.
    Key {
        /// OpenSSH, PEM or PuTTY text.
        private_key: String,
        /// The key's passphrase, when it has one.
        passphrase: Option<String>,
    },
}

/// One installation. Deliberately without `Debug`: it holds secrets.
#[derive(uniffi::Record)]
pub struct NodeInstallRequest {
    /// The server's address; the node's link names it too.
    pub host: String,
    /// Its SSH port.
    pub port: u16,
    /// Accept a key exchange without a post-quantum half; only after the
    /// person agreed to it.
    pub allow_classical: bool,
    /// [`NodeServerKey::fingerprint`] the person has confirmed.
    pub fingerprint: String,
    /// The login name.
    pub user: String,
    /// How to log in.
    pub login: NodeServerLogin,
    /// For `sudo` when the login is not root; the login password by default.
    #[uniffi(default = None)]
    pub sudo_password: Option<String>,
    /// Keep sealed messages for people who are offline.
    pub keep_messages: bool,
    /// The node's menu on the server in Russian, else in English.
    pub russian: bool,
    /// The node's own port, when the hosting opens only some.
    #[uniffi(default = None)]
    pub node_port: Option<u16>,
}

/// Where an installation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NodeInstallStep {
    /// Connecting.
    Connect,
    /// Logging in.
    Login,
    /// Looking at the system.
    Prepare,
    /// The server downloads the node.
    Download,
    /// Its signature is checked.
    Verify,
    /// The node starts.
    Start,
    /// Its port is opened.
    Firewall,
}

/// Hears the steps of an installation.
#[uniffi::export(with_foreign)]
pub trait NodeInstallListener: Send + Sync {
    /// A step begins.
    fn on_step(&self, step: NodeInstallStep);
}

/// What a piece of advice is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NodeAdviceTopic {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NodePackageManager {
    /// Debian, Ubuntu.
    Apt,
    /// Fedora, RHEL.
    Dnf,
}

/// One point of the server's protection. The app words it and the command to
/// fix it: the server must not suggest what to run.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NodeAdvice {
    /// What it is about.
    pub topic: NodeAdviceTopic,
    /// Whether the point holds; `None` — could not tell.
    pub good: Option<bool>,
    /// For the command.
    pub package_manager: Option<NodePackageManager>,
    /// To let in before a firewall is turned on.
    pub ssh_port: Option<u16>,
    /// To let in before a firewall is turned on.
    pub node_port: Option<u16>,
}

/// The node on the server.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct InstalledNode {
    /// `min://node?…`, to be saved as one from a QR.
    pub link: String,
    /// The node was there before: its role and address are its own.
    pub already: bool,
    /// Whether the node keeps messages; `None` — an earlier node did not say.
    pub keeps_messages: Option<bool>,
    /// How well the server is protected.
    pub advice: Vec<NodeAdvice>,
}

/// How an installation ended well.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NodeInstallOutcome {
    /// The node answers at the address the person typed: save it.
    Ready {
        /// The node.
        node: InstalledNode,
    },
    /// The server says a node was there before, and its link leads to other
    /// addresses than the one the person typed. It may be the node's domain
    /// name; it may be somebody else's node, handed out by a server that was
    /// taken over. Show the addresses and ask before saving.
    OtherAddress {
        /// Where the link leads besides the typed address: 1 to 8 checked
        /// hosts, no text of the server.
        hosts: Vec<String>,
        /// The node, not to be saved without the person's word.
        node: InstalledNode,
    },
}

/// Learn the host key of a server, for the person to confirm. Neither a login
/// nor a password is sent.
#[uniffi::export(async_runtime = "tokio")]
pub async fn node_server_key(
    host: String,
    port: u16,
    allow_classical: bool,
) -> Result<NodeServerKey, NodeInstallError> {
    let key = provision::server_key(&server(host, port, allow_classical)).await?;
    Ok(NodeServerKey {
        fingerprint: key.fingerprint,
        algorithm: key.algorithm,
        key_exchange: key.key_exchange,
        post_quantum: key.post_quantum,
    })
}

/// One attempt to install a node; make a new one for the next.
#[derive(Default, uniffi::Object)]
pub struct NodeInstaller {
    cancel: CancellationToken,
}

#[uniffi::export(async_runtime = "tokio")]
impl NodeInstaller {
    /// A fresh attempt.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Install the node, or take the link of the one already there.
    pub async fn run(
        &self,
        request: NodeInstallRequest,
        listener: Arc<dyn NodeInstallListener>,
    ) -> Result<NodeInstallOutcome, NodeInstallError> {
        self.install(request, None, listener).await
    }

    /// Close the connection. The server finishes what it has begun, so a
    /// repeat takes the link.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

impl NodeInstaller {
    /// [`Self::run`] with a release of another place: for the tests, never for
    /// the foreign side.
    #[doc(hidden)]
    pub async fn install(
        &self,
        request: NodeInstallRequest,
        release: Option<provision::Release>,
        listener: Arc<dyn NodeInstallListener>,
    ) -> Result<NodeInstallOutcome, NodeInstallError> {
        let host = request.host.clone();
        let keep_messages = request.keep_messages;
        let request = provision::InstallRequest {
            server: server(request.host, request.port, request.allow_classical),
            fingerprint: request.fingerprint,
            user: request.user,
            login: match request.login {
                NodeServerLogin::Password { password } => {
                    provision::Login::Password(Secret::new(password))
                }
                NodeServerLogin::Key {
                    private_key,
                    passphrase,
                } => provision::Login::Key {
                    private_key: Secret::new(private_key),
                    passphrase: passphrase.map(Secret::new),
                },
            },
            sudo_password: request.sudo_password.map(Secret::new),
            role: if keep_messages {
                provision::Role::Mail
            } else {
                provision::Role::Relay
            },
            language: if request.russian {
                provision::Language::Ru
            } else {
                provision::Language::En
            },
            node_port: request.node_port,
            release,
        };
        let on_step = |step| listener.on_step(convert_step(step));
        let done = provision::install(request, on_step, self.cancel.clone()).await?;
        judge(done, &host, keep_messages)
    }
}

/// The last check of what the server said. Only a node that was there before
/// may be known under another address, and that goes to the person: `already`
/// is the server's own word, so it never makes a link pass unseen.
fn judge(
    done: provision::Installed,
    host: &str,
    keep_messages: bool,
) -> Result<NodeInstallOutcome, NodeInstallError> {
    let hosts = other_hosts(&done.link, host).ok_or(NodeInstallError::BadAnswer)?;
    if !hosts.is_empty() && !done.already {
        return Err(NodeInstallError::BadAnswer);
    }
    let node = InstalledNode {
        link: done.link,
        already: done.already,
        keeps_messages: if done.already {
            done.role.map(|r| r == provision::Role::Mail)
        } else {
            Some(keep_messages)
        },
        advice: done.advice.into_iter().map(convert_advice).collect(),
    };
    Ok(if hosts.is_empty() {
        NodeInstallOutcome::Ready { node }
    } else {
        NodeInstallOutcome::OtherAddress { hosts, node }
    })
}

fn server(host: String, port: u16, allow_classical: bool) -> provision::Server {
    provision::Server {
        host,
        port,
        allow_classical,
        limits: provision::Limits::default(),
    }
}

/// The hosts of `link` that are not `typed`, each once. `None` — not a link
/// our installer gives: one that parses as one from a QR, with every road
/// wrapped and pinned to the node's certificate, and without a label: that
/// would be the server's own words on the screen.
fn other_hosts(link: &str, typed: &str) -> Option<Vec<String>> {
    let roads = parse_node_link_roads(link)?;
    if link.split(['?', '&']).any(|field| field.starts_with("n=")) {
        return None;
    }
    if roads.iter().any(|r| r.wrapper.is_none() || r.pin.is_none()) {
        return None;
    }
    let mut hosts: Vec<String> = Vec::new();
    for road in roads {
        if !same_host(&road.host, typed) && !hosts.iter().any(|h| same_host(h, &road.host)) {
            hosts.push(road.host);
        }
    }
    Some(hosts)
}

/// One address in two spellings: brackets, letter case, the final dot of a
/// name, the zeros of an IPv6.
fn same_host(a: &str, b: &str) -> bool {
    let plain = |host: &str| {
        let host = host.trim().trim_matches(['[', ']']);
        host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
    };
    let (a, b) = (plain(a), plain(b));
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn convert_step(step: provision::Step) -> NodeInstallStep {
    match step {
        provision::Step::Connect => NodeInstallStep::Connect,
        provision::Step::Login => NodeInstallStep::Login,
        provision::Step::Prepare => NodeInstallStep::Prepare,
        provision::Step::Download => NodeInstallStep::Download,
        provision::Step::Verify => NodeInstallStep::Verify,
        provision::Step::Start => NodeInstallStep::Start,
        provision::Step::Firewall => NodeInstallStep::Firewall,
    }
}

fn convert_advice(advice: provision::Advice) -> NodeAdvice {
    NodeAdvice {
        topic: match advice.topic {
            provision::Topic::SshKeyOnly => NodeAdviceTopic::SshKeyOnly,
            provision::Topic::GuessingBlocked => NodeAdviceTopic::GuessingBlocked,
            provision::Topic::Firewall => NodeAdviceTopic::Firewall,
            provision::Topic::Updates => NodeAdviceTopic::Updates,
            provision::Topic::NoRebootPending => NodeAdviceTopic::NoRebootPending,
        },
        good: advice.good,
        package_manager: advice.package_manager.map(|p| match p {
            provision::PackageManager::Apt => NodePackageManager::Apt,
            provision::PackageManager::Dnf => NodePackageManager::Dnf,
        }),
        ssh_port: advice.ssh_port,
        node_port: advice.node_port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPED: &str = "203.0.113.7";

    fn wrapper() -> String {
        format!("t1.{}.16-64.0-32.0-2.15-60", "ab".repeat(32))
    }

    fn link(host: &str) -> String {
        let pin = "9f".repeat(32);
        format!("min://node?h={host}&p=7001&w={}&k={pin}", wrapper())
    }

    /// What the app gets when the server says `already` and gives `link`.
    fn told(link: String, already: bool, typed: &str) -> Result<Vec<String>, NodeInstallError> {
        let said = provision::Installed {
            link: link.clone(),
            already,
            role: Some(provision::Role::Relay),
            advice: Vec::new(),
        };
        judge(said, typed, true).map(|outcome| {
            let (hosts, node) = match outcome {
                NodeInstallOutcome::Ready { node } => (Vec::new(), node),
                NodeInstallOutcome::OtherAddress { hosts, node } => {
                    assert!(!hosts.is_empty(), "nothing to ask about");
                    (hosts, node)
                }
            };
            assert_eq!((node.link, node.already), (link, already));
            assert_eq!(node.keeps_messages, Some(!already), "whose role");
            hosts
        })
    }

    #[test]
    fn a_fresh_node_is_at_the_typed_address() {
        assert_eq!(told(link(TYPED), false, TYPED), Ok(vec![]));
        let foreign = told(link("198.51.100.9"), false, TYPED);
        assert_eq!(foreign, Err(NodeInstallError::BadAnswer));
        for (said, typed) in [
            ("[2001:db8::1]", "2001:DB8:0::1"),
            // The way the installer writes it.
            ("%5B2001%3Adb8%3A%3A1%5D", "[2001:db8::1]"),
            ("Node.example.org", "node.example.org."),
        ] {
            assert_eq!(told(link(said), false, typed), Ok(vec![]), "{said}");
        }
    }

    #[test]
    fn an_earlier_node_at_another_address_is_for_the_person_to_judge() {
        assert_eq!(told(link(TYPED), true, TYPED), Ok(vec![]));
        let foreign = told(link("198.51.100.9"), true, TYPED);
        assert_eq!(foreign, Ok(vec!["198.51.100.9".to_owned()]));
        // One road of ours does not cover for a foreign one, in either place.
        let mixed = |a: &str, b: &str| format!("{}&h1={b}&p1=7002", link(a));
        for both in [mixed(TYPED, "example.net"), mixed("example.net", TYPED)] {
            assert_eq!(
                told(both.clone(), true, TYPED),
                Ok(vec!["example.net".into()])
            );
            assert_eq!(told(both, false, TYPED), Err(NodeInstallError::BadAnswer));
        }
        let twice = mixed("example.net", "EXAMPLE.net");
        assert_eq!(told(twice, true, TYPED), Ok(vec!["example.net".into()]));
    }

    #[test]
    fn a_link_our_installer_never_gives_is_refused() {
        let bare = format!("min://node?h={TYPED}&p=7001");
        let no_pin = format!("{bare}&w={}", wrapper());
        let no_wrapper = format!("{bare}&k={}", "9f".repeat(32));
        for bad in [
            bare,
            no_pin,
            no_wrapper,
            link("a%1Bb"),
            format!("{}&n=Call%20me", link(TYPED)),
        ] {
            for already in [false, true] {
                let got = told(bad.clone(), already, TYPED);
                assert_eq!(got, Err(NodeInstallError::BadAnswer), "{bad}");
            }
        }
    }
}
