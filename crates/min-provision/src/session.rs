// SPDX-License-Identifier: Apache-2.0
//! The SSH connection: keys agreed, the host key checked, the login, commands.

use std::borrow::Cow;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{
    Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
};
use russh::{cipher, kex, AlgorithmKind, ChannelMsg, Disconnect, MethodKind, Preferred};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::{Login, ProvisionError, Secret, Server};

/// Both halves have to fall before the session opens. ML-KEM first; `sntrup761`
/// is what OpenSSH had before 9.9, under two names.
const HYBRID_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
/// Offered only when the person agreed to it.
const HYBRID_THEN_CLASSICAL_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
/// AEAD only.
const CIPHERS: &[cipher::Name] = &[cipher::CHACHA20_POLY1305, cipher::AES_256_GCM];
/// No SHA-1 signatures.
const HOST_KEYS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
];
/// A dead connection is noticed after three of these.
const KEEPALIVE: Duration = Duration::from_secs(10);
const KEEPALIVE_MAX: usize = 3;
/// All a command may print, both streams together.
const OUTPUT_MAX: usize = 256 * 1024;
/// Rounds of keyboard-interactive: the password, then at most an empty one.
const PROMPT_ROUNDS_MAX: usize = 4;

/// The server's host key and how the session keys were agreed.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerKey {
    /// `SHA256:…`, as `ssh` and the hosting panels print it.
    pub fingerprint: String,
    /// `ssh-ed25519` and the like.
    pub algorithm: String,
    /// The negotiated exchange: `mlkem768x25519-sha256` where the server has it.
    pub key_exchange: String,
    /// Whether it has a post-quantum half.
    pub post_quantum: bool,
}

impl std::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKey")
            .field("fingerprint", &"<redacted>")
            .field("key_exchange", &self.key_exchange)
            .finish()
    }
}

/// What the handshake saw.
#[derive(Default)]
struct Seen {
    fingerprint: Option<String>,
    algorithm: String,
    key_exchange: Option<kex::Name>,
    mismatch: bool,
}

struct Watcher {
    expected: Option<String>,
    seen: Arc<Mutex<Seen>>,
}

impl client::Handler for Watcher {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = key.public_key();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let good = self.expected.as_ref().is_none_or(|e| *e == fingerprint);
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.algorithm = key.algorithm().to_string();
        seen.fingerprint = Some(fingerprint);
        seen.mismatch = !good;
        Ok(good)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.key_exchange = Some(names.kex);
        Ok(())
    }
}

/// `limit` for a stage of the talk.
async fn within<T>(
    limit: Duration,
    stage: impl std::future::Future<Output = Result<T, ProvisionError>>,
) -> Result<T, ProvisionError> {
    tokio::time::timeout(limit, stage)
        .await
        .unwrap_or(Err(ProvisionError::TimedOut))
}

/// After the handshake any fault of the SSH layer means the session is over.
fn cut(_: russh::Error) -> ProvisionError {
    ProvisionError::Disconnected
}

/// One SSH connection; dropping it closes the socket.
pub(crate) struct Session {
    handle: Handle<Watcher>,
    key: ServerKey,
    login_limit: Duration,
}

impl Session {
    /// Connects and agrees on keys. With `expected` a server with another key
    /// is refused before anything of the person's is sent.
    pub(crate) async fn open(
        server: &Server,
        expected: Option<String>,
    ) -> Result<Self, ProvisionError> {
        let host = server.bare_host()?;
        let connect = TcpStream::connect((host, server.port));
        let stream = tokio::time::timeout(server.limits.connect, connect)
            .await
            .map_err(|_| ProvisionError::Unreachable)?
            .map_err(|_| ProvisionError::Unreachable)?;
        // Small packets back and forth; without it each waits for the last.
        stream.set_nodelay(true).ok();
        let kex = if server.allow_classical {
            HYBRID_THEN_CLASSICAL_KEX
        } else {
            HYBRID_KEX
        };
        let mut config = client::Config::default();
        config.preferred = Preferred {
            kex: Cow::Borrowed(kex),
            key: Cow::Borrowed(HOST_KEYS),
            cipher: Cow::Borrowed(CIPHERS),
            ..Preferred::DEFAULT
        };
        config.keepalive_interval = Some(KEEPALIVE);
        config.keepalive_max = KEEPALIVE_MAX;
        let seen = Arc::new(Mutex::new(Seen::default()));
        let watcher = Watcher {
            expected,
            seen: seen.clone(),
        };
        let shaken = within(server.limits.handshake, async {
            client::connect_stream(Arc::new(config), stream, watcher)
                .await
                .map_err(|e| match e {
                    russh::Error::NoCommonAlgo {
                        kind: AlgorithmKind::Kex,
                        ..
                    } if !server.allow_classical => ProvisionError::NoPostQuantum,
                    _ => ProvisionError::NotSsh,
                })
        })
        .await;
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.mismatch {
            return Err(ProvisionError::HostKeyChanged);
        }
        let handle = shaken?;
        let (Some(fingerprint), Some(key_exchange)) = (seen.fingerprint.take(), seen.key_exchange)
        else {
            return Err(ProvisionError::NotSsh);
        };
        let post_quantum = HYBRID_KEX.contains(&key_exchange);
        tracing::info!(
            key_exchange = key_exchange.as_ref(),
            post_quantum,
            "SSH keys agreed"
        );
        Ok(Self {
            handle,
            key: ServerKey {
                fingerprint,
                algorithm: std::mem::take(&mut seen.algorithm),
                key_exchange: key_exchange.as_ref().to_owned(),
                post_quantum,
            },
            login_limit: server.limits.login,
        })
    }

    pub(crate) fn key(&self) -> &ServerKey {
        &self.key
    }

    pub(crate) async fn close(self) {
        let bye = self.handle.disconnect(Disconnect::ByApplication, "", "");
        // Politeness only: the drop closes the socket anyway.
        tokio::time::timeout(Duration::from_secs(2), bye).await.ok();
    }

    /// Logs in; `key` is the private key of [`Login::Key`], already read.
    pub(crate) async fn login(
        &mut self,
        user: &str,
        login: &Login,
        key: Option<PrivateKey>,
    ) -> Result<(), ProvisionError> {
        let limit = self.login_limit;
        within(limit, async {
            match (login, key) {
                (Login::Password(password), _) => self.by_password(user, password).await,
                (Login::Key { .. }, Some(key)) => self.by_key(user, key).await,
                (Login::Key { .. }, None) => Err(ProvisionError::KeyUnreadable),
            }
        })
        .await
    }

    async fn by_password(&mut self, user: &str, password: &Secret) -> Result<(), ProvisionError> {
        // `russh` wipes this copy when the attempt is over.
        let sent = self
            .handle
            .authenticate_password(user, password.expose())
            .await
            .map_err(cut)?;
        match sent {
            AuthResult::Success => Ok(()),
            AuthResult::Failure {
                partial_success: true,
                ..
            } => Err(ProvisionError::MoreAuthNeeded),
            AuthResult::Failure {
                remaining_methods, ..
            } => {
                let takes = |m| remaining_methods.contains(&m);
                if takes(MethodKind::Password) {
                    Err(ProvisionError::WrongPassword)
                } else if takes(MethodKind::KeyboardInteractive) {
                    self.by_prompt(user, password).await
                } else {
                    Err(ProvisionError::PasswordLoginOff)
                }
            }
        }
    }

    /// Some servers take the password only as an answer to a prompt.
    async fn by_prompt(&mut self, user: &str, password: &Secret) -> Result<(), ProvisionError> {
        let mut answered = false;
        let mut state = self
            .handle
            .authenticate_keyboard_interactive_start(user, None)
            .await
            .map_err(cut)?;
        for _ in 0..PROMPT_ROUNDS_MAX {
            let answers = match state {
                KeyboardInteractiveAuthResponse::Success => return Ok(()),
                KeyboardInteractiveAuthResponse::Failure {
                    partial_success, ..
                } => {
                    return Err(if partial_success {
                        ProvisionError::MoreAuthNeeded
                    } else {
                        ProvisionError::WrongPassword
                    })
                }
                KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                    match prompts.as_slice() {
                        [] => Vec::new(),
                        // One hidden prompt is the password; a second one, or
                        // a visible one, is another factor.
                        [prompt] if !prompt.echo && !answered => {
                            answered = true;
                            vec![password.expose().to_owned()]
                        }
                        _ => return Err(ProvisionError::MoreAuthNeeded),
                    }
                }
            };
            state = self
                .handle
                .authenticate_keyboard_interactive_respond(answers)
                .await
                .map_err(cut)?;
        }
        Err(ProvisionError::MoreAuthNeeded)
    }

    async fn by_key(&mut self, user: &str, key: PrivateKey) -> Result<(), ProvisionError> {
        let hash = if key.algorithm().is_rsa() {
            // A server that does not say gets SHA-512, never SHA-1.
            let named = self.handle.best_supported_rsa_hash().await.map_err(cut)?;
            named.flatten().or(Some(HashAlg::Sha512))
        } else {
            None
        };
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        let sent = self
            .handle
            .authenticate_publickey(user, key)
            .await
            .map_err(cut)?;
        match sent {
            AuthResult::Success => Ok(()),
            AuthResult::Failure {
                partial_success: true,
                ..
            } => Err(ProvisionError::MoreAuthNeeded),
            AuthResult::Failure { .. } => Err(ProvisionError::KeyRejected),
        }
    }

    /// Starts a command. Its text is seen by everyone on the server: nothing
    /// secret goes in.
    pub(crate) async fn run(&self, command: &str) -> Result<Command, ProvisionError> {
        within(self.login_limit, async {
            let channel = self.handle.channel_open_session().await.map_err(cut)?;
            channel.exec(true, command).await.map_err(cut)?;
            Ok(Command {
                channel,
                status: None,
                seen: 0,
            })
        })
        .await
    }
}

/// Reads a private key; the passphrase is asked for only when the key has one.
pub(crate) async fn read_key(
    text: &Secret,
    passphrase: Option<&Secret>,
) -> Result<PrivateKey, ProvisionError> {
    let text = Zeroizing::new(text.expose().trim().replace("\r\n", "\n"));
    let passphrase = passphrase.map(|p| Zeroizing::new(p.expose().to_owned()));
    let read = move || match russh::keys::decode_secret_key(&text, None) {
        Ok(key) => Ok(key),
        Err(plain) => {
            let locked = matches!(plain, russh::keys::Error::KeyIsEncrypted)
                || text.contains("ENCRYPTED")
                || (text.starts_with("PuTTY-") && !text.contains("Encryption: none"));
            match passphrase {
                _ if !locked => Err(ProvisionError::KeyUnreadable),
                None => Err(ProvisionError::KeyNeedsPassphrase),
                Some(p) => russh::keys::decode_secret_key(&text, Some(&p))
                    .map_err(|_| ProvisionError::KeyNeedsPassphrase),
            }
        }
    };
    // bcrypt and Argon2 take their time on purpose.
    tokio::task::spawn_blocking(read)
        .await
        .unwrap_or(Err(ProvisionError::KeyUnreadable))
}

/// What a running command gives next.
pub(crate) enum Output {
    /// From its stdout.
    Out(Bytes),
    /// From its stderr.
    Err(Bytes),
    /// It is over; `Some(0)` is success, `None` — killed or not said.
    End(Option<u32>),
}

/// A running command.
pub(crate) struct Command {
    channel: russh::Channel<client::Msg>,
    status: Option<u32>,
    seen: usize,
}

impl Command {
    pub(crate) async fn next(&mut self) -> Result<Output, ProvisionError> {
        loop {
            let output = match self.channel.wait().await {
                Some(ChannelMsg::Data { data }) => Output::Out(data),
                Some(ChannelMsg::ExtendedData { data, .. }) => Output::Err(data),
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    self.status = Some(exit_status);
                    continue;
                }
                // The rest of its output may still be on the way after the
                // status, so only the close ends it.
                Some(ChannelMsg::Close) => return Ok(Output::End(self.status)),
                Some(ChannelMsg::Failure) => return Err(ProvisionError::BadAnswer),
                Some(_) => continue,
                None if self.status.is_some() => return Ok(Output::End(self.status)),
                None => return Err(ProvisionError::Disconnected),
            };
            let (Output::Out(data) | Output::Err(data)) = &output else {
                continue;
            };
            self.seen += data.len();
            if self.seen > OUTPUT_MAX {
                return Err(ProvisionError::BadAnswer);
            }
            return Ok(output);
        }
    }

    pub(crate) async fn send(&self, data: Bytes) -> Result<(), ProvisionError> {
        self.channel.data_bytes(data).await.map_err(cut)
    }

    pub(crate) async fn end_input(&self) -> Result<(), ProvisionError> {
        self.channel.eof().await.map_err(cut)
    }
}
