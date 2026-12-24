// SPDX-License-Identifier: Apache-2.0
//! What the caller gives: the server, the login, the wishes for the node.

use std::fmt;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::ProvisionError;

/// RFC 1035: a full DNS name is at most 253 bytes.
const HOST_MAX_LEN: usize = 253;
const USER_MAX_LEN: usize = 256;

/// A password, passphrase or private key: wiped when dropped, never printed,
/// never copied.
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Takes the text over without a copy.
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Where the SSH server is and what is acceptable from it.
#[derive(Clone)]
pub struct Server {
    /// IPv4, IPv6 (with or without brackets) or a DNS name.
    pub host: String,
    /// Its SSH port.
    pub port: u16,
    /// Accept a key exchange without a post-quantum half: whoever records the
    /// session today may read it, password included, some years later.
    pub allow_classical: bool,
    /// How long each stage may take.
    pub limits: Limits,
}

impl Server {
    /// The host without brackets, checked.
    pub(crate) fn bare_host(&self) -> Result<&str, ProvisionError> {
        let host = self.host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let shape = |c: char| c.is_ascii_alphanumeric() || ".:_-".contains(c);
        let ok = !host.is_empty()
            && host.len() <= HOST_MAX_LEN
            && !host.starts_with(['-', '.', '_'])
            && host.chars().all(shape)
            && self.port != 0;
        ok.then_some(host).ok_or(ProvisionError::BadRequest)
    }
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Server(<redacted>)")
    }
}

/// How long each stage may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// To reach the address.
    pub connect: Duration,
    /// To agree on keys.
    pub handshake: Duration,
    /// To log in and to look around.
    pub login: Duration,
    /// For the installer, download included.
    pub install: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(15),
            handshake: Duration::from_secs(20),
            login: Duration::from_secs(30),
            install: Duration::from_secs(600),
        }
    }
}

/// How to log in.
#[derive(Debug)]
pub enum Login {
    /// By password.
    Password(Secret),
    /// By private key.
    Key {
        /// OpenSSH, PEM or PuTTY text.
        private_key: Secret,
        /// The key's own passphrase.
        passphrase: Option<Secret>,
    },
}

/// What the node does for others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Only forwards.
    Relay,
    /// Also keeps sealed messages for those who are offline.
    Mail,
}

impl Role {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Mail => "mail",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        [Self::Relay, Self::Mail]
            .into_iter()
            .find(|r| r.name() == name)
    }
}

/// The language of the node's menu on the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// English.
    En,
    /// Russian.
    Ru,
}

impl Language {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
        }
    }
}

/// Another place to take the signed release from than the installer's own.
#[derive(Debug, Clone)]
pub struct Release {
    /// Where the files are.
    pub url: String,
    /// The public key that signed them.
    pub key: String,
}

/// One installation.
pub struct InstallRequest {
    /// The server.
    pub server: Server,
    /// `SHA256:…` from [`crate::server_key`], confirmed by the person.
    pub fingerprint: String,
    /// The login name.
    pub user: String,
    /// How to log in.
    pub login: Login,
    /// For `sudo` when the login is not root; the login password by default.
    pub sudo_password: Option<Secret>,
    /// What the node does.
    pub role: Role,
    /// The language of the node's menu on the server.
    pub language: Language,
    /// The node's own port; picked by the node when `None`.
    pub node_port: Option<u16>,
    /// `None` is the release the installer names itself.
    pub release: Option<Release>,
}

impl fmt::Debug for InstallRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstallRequest(<redacted>)")
    }
}

impl InstallRequest {
    /// Refuses what cannot be a login before anything is sent.
    pub(crate) fn check(&self) -> Result<(), ProvisionError> {
        let user_ok = !self.user.is_empty()
            && self.user.len() <= USER_MAX_LEN
            && !self.user.chars().any(char::is_control);
        // They end up between double quotes of a shell command.
        let plain = |text: &str| {
            text.chars()
                .all(|c| c.is_ascii_alphanumeric() || " .:/_~%+=@-".contains(c))
        };
        let release_ok = self
            .release
            .as_ref()
            .is_none_or(|r| plain(&r.url) && plain(&r.key));
        if !user_ok || !release_ok || self.node_port == Some(0) {
            return Err(ProvisionError::BadRequest);
        }
        self.server.bare_host().map(|_| ())
    }

    /// The password for `sudo`.
    pub(crate) fn sudo_secret(&self) -> Option<&Secret> {
        self.sudo_password.as_ref().or(match &self.login {
            Login::Password(password) => Some(password),
            Login::Key { .. } => None,
        })
    }
}
