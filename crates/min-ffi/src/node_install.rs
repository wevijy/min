// SPDX-License-Identifier: Apache-2.0
//! TASK-877: put a node on the person's own server over SSH. The work is in
//! `min-provision`; here are its types for the foreign side and the last check
//! of the link, by the same parser a QR goes through.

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
    ) -> Result<InstalledNode, NodeInstallError> {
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
    ) -> Result<InstalledNode, NodeInstallError> {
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
        if !link_is_ours(&done.link, (!done.already).then_some(&host)) {
            return Err(NodeInstallError::BadAnswer);
        }
        Ok(InstalledNode {
            link: done.link,
            already: done.already,
            keeps_messages: if done.already {
                done.role.map(|r| r == provision::Role::Mail)
            } else {
                Some(keep_messages)
            },
            advice: done.advice.into_iter().map(convert_advice).collect(),
        })
    }
}

fn server(host: String, port: u16, allow_classical: bool) -> provision::Server {
    provision::Server {
        host,
        port,
        allow_classical,
        limits: provision::Limits::default(),
    }
}

/// A link the installer may give: it parses as one from a QR, every road is
/// wrapped, and a node just installed answers at the address it was installed
/// at — else a server taken over could hand out somebody else's node.
fn link_is_ours(link: &str, installed_at: Option<&String>) -> bool {
    let bare = |host: &str| host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    parse_node_link_roads(link).is_some_and(|roads| {
        roads.iter().all(|road| {
            road.wrapper.is_some() && installed_at.is_none_or(|host| bare(host) == bare(&road.host))
        })
    })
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
    use super::link_is_ours;

    #[test]
    fn only_a_wrapped_link_to_the_same_server_is_ours() {
        let link = |host: &str| {
            let w = format!("t1.{}.16-64.0-32.0-2.15-60", "ab".repeat(32));
            format!("min://node?h={host}&p=7001&w={w}&k={}", "9f".repeat(32))
        };
        let at = |host: &str| Some(host.to_owned());
        assert!(link_is_ours(
            &link("203.0.113.7"),
            at("203.0.113.7").as_ref()
        ));
        assert!(link_is_ours(
            &link("[2001:db8::1]"),
            at("2001:DB8::1").as_ref()
        ));
        assert!(!link_is_ours(
            &link("198.51.100.9"),
            at("203.0.113.7").as_ref()
        ));
        // The way the installer writes it.
        assert!(link_is_ours(
            &link("%5B2001%3Adb8%3A%3A1%5D"),
            at("[2001:db8::1]").as_ref()
        ));
        // A node that was there may be known under another name.
        assert!(link_is_ours(&link("node.example.org"), None));
        assert!(!link_is_ours("min://node?h=203.0.113.7&p=7001", None));
        assert!(!link_is_ours("min://node?h=203.0.113.7", None));
    }
}
