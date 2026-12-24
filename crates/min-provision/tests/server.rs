// SPDX-License-Identifier: Apache-2.0
//! The installer's client against an SSH server that says what a test wants,
//! hostile things included. The real `sshd` and `install.sh` are in
//! `deploy/check_provision.py`.

use std::borrow::Cow;
use std::io::Write;
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use min_provision::{
    install, server_key, InstallRequest, Installed, Language, Limits, Login, ProvisionError, Role,
    Secret, Server, Step,
};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Config, Msg, Response, Session};
use russh::{kex, Channel, ChannelId, MethodKind, MethodSet, Preferred};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const PASSWORD: &str = "throwaway-login-password";
const SUDO_PASSWORD: &str = "throwaway-sudo-password";
const USER: &str = "throwaway-user";
const LINK: &str = "min://node?h=203.0.113.7&p=7001&w=t1.abababab.1-2&k=cdcdcdcd";
const PROMPT: &str = "min-sudo-password:";

/// One thing the server does in answer to a command.
#[derive(Clone)]
enum Act {
    Out(String),
    Err(String),
    /// Waits until this many bytes of input came in all.
    Input(usize),
    Exit(u32),
    /// Says nothing more.
    Hang,
    /// Endless output.
    Flood,
    /// Closes the connection.
    Cut,
}

fn out(text: &str) -> Act {
    Act::Out(text.to_owned())
}

/// How the server behaves.
#[derive(Clone)]
struct Manner {
    kex: &'static [kex::Name],
    methods: &'static [MethodKind],
    /// Takes the password as an answer to a prompt.
    prompts: usize,
    probe: Vec<Act>,
    work: Vec<Act>,
}

impl Default for Manner {
    fn default() -> Self {
        Self {
            kex: Preferred::DEFAULT_KEX,
            methods: &[MethodKind::Password, MethodKind::PublicKey],
            prompts: 0,
            probe: vec![out("Welcome!\n\nmin-probe 0 yes free\n"), Act::Exit(0)],
            work: installed(),
        }
    }
}

trait DefaultKex {
    const DEFAULT_KEX: &'static [kex::Name];
}
impl DefaultKex for Preferred {
    const DEFAULT_KEX: &'static [kex::Name] = &[
        kex::MLKEM768X25519_SHA256,
        kex::CURVE25519,
        kex::EXTENSION_SUPPORT_AS_SERVER,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ];
}

/// What the installer says when all goes well.
fn installed() -> Vec<Act> {
    vec![
        out("\nmin-ready 1\n"),
        Act::Input(script_len()),
        out("min-node 1\nstep down"),
        out("load\nstep verify\nstep start\nstep firewall\n"),
        Act::Err("Скачиваю…\n".into()),
        out(&format!("link {LINK}\nadvice ssh password\ndone\n")),
        Act::Exit(0),
    ]
}

fn script_len() -> usize {
    include_str!("../../../deploy/install.sh").len()
}

/// What the server was told.
#[derive(Default)]
struct Heard {
    logins: Vec<String>,
    commands: Vec<String>,
    input: Vec<u8>,
}

struct Fake {
    manner: Manner,
    heard: Arc<Mutex<Heard>>,
    key: Option<russh::keys::PublicKey>,
    rounds: usize,
}

impl russh::server::Handler for Fake {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let mut heard = self.heard.lock().unwrap();
        heard.logins.push(format!("{user}:{password}"));
        Ok(if password == PASSWORD && user == USER {
            Auth::Accept
        } else {
            // As OpenSSH: a wrong password does not take the method away.
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(self.manner.methods)),
                partial_success: false,
            }
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if let Some(answers) = response {
            for answer in answers {
                let answer = String::from_utf8_lossy(&answer).into_owned();
                self.heard.lock().unwrap().logins.push(answer);
            }
            self.rounds += 1;
        }
        Ok(if self.rounds == self.manner.prompts {
            Auth::Accept
        } else {
            Auth::Partial {
                name: Cow::Borrowed(""),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Borrowed(&[(Cow::Borrowed("Password: "), false)]),
            }
        })
    }

    async fn auth_publickey(
        &mut self,
        _: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.key.as_ref() == Some(key.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        _: ChannelId,
        data: &[u8],
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.heard.lock().unwrap().input.extend_from_slice(data);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        let command = String::from_utf8_lossy(command).into_owned();
        let acts = if command.contains("min-probe") {
            self.manner.probe.clone()
        } else {
            self.manner.work.clone()
        };
        {
            let mut heard = self.heard.lock().unwrap();
            heard.commands.push(command);
            heard.input.clear();
        }
        let (handle, heard) = (session.handle(), self.heard.clone());
        tokio::spawn(async move {
            for act in acts {
                let sent = match act {
                    Act::Out(text) => handle.data(id, text).await.map_err(drop),
                    Act::Err(text) => handle.extended_data(id, 1, text).await.map_err(drop),
                    Act::Input(size) => {
                        while heard.lock().unwrap().input.len() < size {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        Ok(())
                    }
                    Act::Exit(status) => {
                        handle.exit_status_request(id, status).await.ok();
                        handle.eof(id).await.ok();
                        handle.close(id).await
                    }
                    Act::Hang => return,
                    Act::Flood => loop {
                        if handle.data(id, "x\n".repeat(4000)).await.is_err() {
                            return;
                        }
                    },
                    Act::Cut => handle
                        .disconnect(russh::Disconnect::ByApplication, "bye".into(), "".into())
                        .await
                        .map_err(drop),
                };
                if sent.is_err() {
                    return;
                }
            }
        });
        Ok(())
    }
}

/// A server on 127.0.0.1 for any number of connections.
struct Running {
    server: Server,
    heard: Arc<Mutex<Heard>>,
    fingerprint: String,
    client_key: PrivateKey,
}

async fn start(manner: Manner) -> Running {
    log();
    let random = || PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (host_key, client_key) = (random(), random());
    let mut config = Config::default();
    config.preferred = Preferred {
        kex: Cow::Borrowed(manner.kex),
        ..Preferred::DEFAULT
    };
    config.methods = MethodSet::from(manner.methods);
    config.auth_rejection_time = Duration::from_millis(10);
    let public = host_key.public_key().clone();
    config.keys = vec![host_key];
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heard = Arc::new(Mutex::new(Heard::default()));
    let (seen, key) = (heard.clone(), client_key.public_key().clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let fake = Fake {
                manner: manner.clone(),
                heard: seen.clone(),
                key: Some(key.clone()),
                rounds: 0,
            };
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, stream, fake).await {
                    session.await.ok();
                }
            });
        }
    });
    Running {
        server: Server {
            host: "127.0.0.1".into(),
            port,
            allow_classical: false,
            limits: Limits {
                connect: Duration::from_secs(5),
                handshake: Duration::from_secs(5),
                login: Duration::from_secs(5),
                install: Duration::from_secs(5),
            },
        },
        heard,
        fingerprint: public.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
        client_key,
    }
}

impl Running {
    fn request(&self) -> InstallRequest {
        InstallRequest {
            server: self.server.clone(),
            fingerprint: self.fingerprint.clone(),
            user: USER.into(),
            login: Login::Password(Secret::new(PASSWORD.into())),
            sudo_password: None,
            role: Role::Mail,
            language: Language::Ru,
            node_port: Some(7001),
            release: None,
        }
    }

    async fn install(&self) -> Result<Installed, ProvisionError> {
        go(self.request()).await
    }
}

async fn go(request: InstallRequest) -> Result<Installed, ProvisionError> {
    install(request, |_| {}, CancellationToken::new()).await
}

/// Everything any crate logs, at the most talkative level.
static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct ToLog;
impl Write for ToLog {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn log() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(|| ToLog)
            .init();
    });
}

#[tokio::test]
async fn the_host_key_and_a_hybrid_exchange_are_told_without_a_login() {
    let s = start(Manner::default()).await;
    let key = server_key(&s.server).await.unwrap();
    assert_eq!(key.fingerprint, s.fingerprint);
    assert!(key.fingerprint.starts_with("SHA256:"));
    assert_eq!(key.algorithm, "ssh-ed25519");
    assert_eq!(key.key_exchange, "mlkem768x25519-sha256");
    assert!(key.post_quantum);
    assert!(s.heard.lock().unwrap().logins.is_empty());
}

/// Ubuntu 22.04 and 24.04, Debian 12: no ML-KEM yet, and no consent is needed.
#[tokio::test]
async fn an_older_server_is_logged_in_to_over_sntrup761() {
    for name in [
        kex::SNTRUP761X25519_SHA512,
        kex::SNTRUP761X25519_SHA512_OPENSSH,
    ] {
        let s = start(Manner {
            kex: Box::leak(Box::new([kex::CURVE25519, name])),
            ..Manner::default()
        })
        .await;
        let key = server_key(&s.server).await.unwrap();
        assert_eq!(
            (key.key_exchange.as_str(), key.post_quantum),
            (name.as_ref(), true)
        );
        assert!(s.install().await.is_ok());
    }
}

#[tokio::test]
async fn ml_kem_goes_before_sntrup761() {
    let mut s = start(Manner {
        kex: &[
            kex::CURVE25519,
            kex::SNTRUP761X25519_SHA512,
            kex::MLKEM768X25519_SHA256,
        ],
        ..Manner::default()
    })
    .await;
    for allow_classical in [false, true] {
        s.server.allow_classical = allow_classical;
        let key = server_key(&s.server).await.unwrap();
        assert_eq!(key.key_exchange, "mlkem768x25519-sha256");
    }
}

#[tokio::test]
async fn a_classical_server_is_refused_until_the_caller_agrees() {
    let mut s = start(Manner {
        kex: &[kex::CURVE25519],
        ..Manner::default()
    })
    .await;
    assert_eq!(
        server_key(&s.server).await,
        Err(ProvisionError::NoPostQuantum)
    );
    assert_eq!(s.install().await, Err(ProvisionError::NoPostQuantum));
    assert!(
        s.heard.lock().unwrap().logins.is_empty(),
        "the password went out"
    );
    s.server.allow_classical = true;
    let key = server_key(&s.server).await.unwrap();
    assert_eq!(
        (key.key_exchange.as_str(), key.post_quantum),
        ("curve25519-sha256", false)
    );
    assert!(s.install().await.is_ok());
}

#[tokio::test]
async fn allowing_a_classical_exchange_still_prefers_the_hybrid() {
    let mut s = start(Manner {
        kex: &[kex::CURVE25519, kex::SNTRUP761X25519_SHA512],
        ..Manner::default()
    })
    .await;
    s.server.allow_classical = true;
    assert!(server_key(&s.server).await.unwrap().post_quantum);
}

#[tokio::test]
async fn a_changed_host_key_gets_no_password() {
    let (s, other) = (
        start(Manner::default()).await,
        start(Manner::default()).await,
    );
    let mut request = s.request();
    request.fingerprint = other.fingerprint;
    assert_eq!(go(request).await, Err(ProvisionError::HostKeyChanged));
    assert!(s.heard.lock().unwrap().logins.is_empty());
    assert!(s.install().await.is_ok(), "control: the right key goes on");
    assert_eq!(s.heard.lock().unwrap().logins.len(), 1);
}

#[tokio::test]
async fn an_installation_sends_the_script_and_brings_the_link() {
    let s = start(Manner::default()).await;
    let steps = Mutex::new(Vec::new());
    let done = install(
        s.request(),
        |step| steps.lock().unwrap().push(step),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!((done.link.as_str(), done.already), (LINK, false));
    assert_eq!(done.advice.len(), 1);
    assert_eq!(
        *steps.lock().unwrap(),
        [
            Step::Connect,
            Step::Login,
            Step::Prepare,
            Step::Download,
            Step::Verify,
            Step::Start,
            Step::Firewall
        ]
    );
    let heard = s.heard.lock().unwrap();
    assert!(heard.input == include_bytes!("../../../deploy/install.sh"));
    let command = &heard.commands[1];
    assert!(command.starts_with("/bin/bash -c '"), "{command}");
    assert!(
        command.contains("--role mail --lang ru --host \"127.0.0.1\" --port 7001"),
        "{command}"
    );
}

#[tokio::test]
async fn the_ways_a_login_fails_are_told_apart() {
    let s = start(Manner::default()).await;
    let mut request = s.request();
    request.login = Login::Password(Secret::new("another".into()));
    assert_eq!(go(request).await, Err(ProvisionError::WrongPassword));

    let s = start(Manner {
        methods: &[MethodKind::PublicKey],
        ..Manner::default()
    })
    .await;
    let mut request = s.request();
    request.login = Login::Password(Secret::new("another".into()));
    assert_eq!(go(request).await, Err(ProvisionError::PasswordLoginOff));

    // Only a prompt: one is the password, a second is another factor.
    for (prompts, verdict) in [(1, Ok(())), (2, Err(ProvisionError::MoreAuthNeeded))] {
        let s = start(Manner {
            methods: &[MethodKind::KeyboardInteractive],
            prompts,
            ..Manner::default()
        })
        .await;
        let mut request = s.request();
        // The fake takes this login by the prompt alone.
        request.user = "prompted".into();
        assert_eq!(go(request).await.map(|_| ()), verdict, "{prompts} prompts");
        let logins = s.heard.lock().unwrap().logins.clone();
        let answered = logins.iter().filter(|l| *l == PASSWORD).count();
        assert_eq!(answered, 1, "the password answers one prompt only");
    }

    let s = start(Manner {
        probe: vec![
            Act::Err("Password change required but no TTY available.\n".into()),
            Act::Exit(1),
        ],
        ..Manner::default()
    })
    .await;
    assert_eq!(s.install().await, Err(ProvisionError::PasswordExpired));
}

#[tokio::test]
async fn a_key_logs_in_and_a_bad_one_is_named() {
    let s = start(Manner::default()).await;
    let by_key = |text: String, passphrase: Option<&str>| {
        let mut request = s.request();
        request.login = Login::Key {
            private_key: Secret::new(text),
            passphrase: passphrase.map(|p| Secret::new(p.into())),
        };
        go(request)
    };
    let mut rng = rand::rng();
    let pem = |key: &PrivateKey| key.to_openssh(LineEnding::LF).unwrap().to_string();
    let plain = pem(&s.client_key);
    let locked = pem(&s.client_key.encrypt(&mut rng, "key-passphrase").unwrap());
    let other = pem(&PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap());

    assert!(by_key(plain.replace('\n', "\r\n"), None).await.is_ok());
    assert_eq!(
        by_key(locked.clone(), Some("key-passphrase"))
            .await
            .map(|_| ()),
        Ok(())
    );
    let tries = s.heard.lock().unwrap().commands.len();
    use ProvisionError::{KeyNeedsPassphrase, KeyRejected, KeyUnreadable};
    assert_eq!(by_key(locked.clone(), None).await, Err(KeyNeedsPassphrase));
    assert_eq!(by_key(locked, Some("no")).await, Err(KeyNeedsPassphrase));
    assert_eq!(
        by_key("ssh-ed25519 AAAA".into(), None).await,
        Err(KeyUnreadable)
    );
    assert_eq!(by_key(plain[..80].into(), None).await, Err(KeyUnreadable));
    assert_eq!(by_key(other, None).await, Err(KeyRejected));
    assert_eq!(s.heard.lock().unwrap().commands.len(), tries);
}

fn with_sudo(work: Vec<Act>) -> Manner {
    Manner {
        probe: vec![out("min-probe 1000 yes ask\n"), Act::Exit(0)],
        work,
        ..Manner::default()
    }
}

#[tokio::test]
async fn sudo_gets_its_password_only_when_it_asks() {
    let line = SUDO_PASSWORD.len() + 1;
    let mut work = vec![
        Act::Err("We trust you have received the lecture. min-sudo-".into()),
        Act::Err("password:".into()),
        Act::Input(line),
        out("\nmin-ready 1\n"),
        Act::Input(line + script_len()),
    ];
    work.extend(installed().into_iter().skip(2));
    let s = start(with_sudo(work)).await;
    let mut request = s.request();
    request.sudo_password = Some(Secret::new(SUDO_PASSWORD.into()));
    assert!(go(request).await.is_ok());
    let heard = s.heard.lock().unwrap();
    assert!(heard
        .input
        .starts_with(format!("{SUDO_PASSWORD}\n#!").as_bytes()));
    assert!(heard.commands[1].starts_with("sudo -k -S -p "));
    let told = heard.commands.join("\n");
    assert!(!told.contains(SUDO_PASSWORD) && !told.contains(PASSWORD));
}

#[tokio::test]
async fn the_ways_sudo_fails_are_told_apart() {
    let refused = |work: Vec<Act>, probe: Option<&str>| {
        let mut manner = with_sudo(work);
        if let Some(line) = probe {
            manner.probe = vec![out(line), Act::Exit(0)];
        }
        manner
    };
    let ask = || Act::Err(PROMPT.into());
    let cases = [
        (
            refused(vec![ask(), Act::Input(5), ask(), Act::Hang], None),
            ProvisionError::SudoWrongPassword,
        ),
        (
            refused(
                vec![
                    ask(),
                    Act::Err("sudo: 1 incorrect password attempt".into()),
                    Act::Exit(1),
                ],
                None,
            ),
            ProvisionError::SudoWrongPassword,
        ),
        (
            refused(
                vec![ask(), Act::Err("not in sudoers".into()), Act::Exit(1)],
                None,
            ),
            ProvisionError::SudoRefused,
        ),
        (
            refused(vec![], Some("min-probe 1000 yes none\n")),
            ProvisionError::SudoRefused,
        ),
        (
            refused(vec![], Some("min-probe 0 no free\n")),
            ProvisionError::Unsupported,
        ),
    ];
    for (manner, verdict) in cases {
        assert_eq!(start(manner).await.install().await, Err(verdict));
    }
    // A key login has no password to try.
    let s = start(with_sudo(vec![])).await;
    let mut request = s.request();
    request.login = Login::Key {
        private_key: Secret::new(s.client_key.to_openssh(LineEnding::LF).unwrap().to_string()),
        passphrase: None,
    };
    assert_eq!(go(request).await, Err(ProvisionError::SudoPasswordNeeded));
}

#[tokio::test]
async fn a_hostile_server_ends_the_talk_and_nothing_more() {
    let after_ready = |acts: Vec<Act>| {
        let mut work = installed();
        work.truncate(2);
        work.extend(acts);
        Manner {
            work,
            ..Manner::default()
        }
    };
    let probe = |acts: Vec<Act>| Manner {
        probe: acts,
        ..Manner::default()
    };
    let cases = [
        (
            "a flood in the probe",
            probe(vec![Act::Flood]),
            ProvisionError::BadAnswer,
        ),
        (
            "no answer of ours",
            probe(vec![out("hi\n"), Act::Exit(0)]),
            ProvisionError::BadAnswer,
        ),
        (
            "a flood",
            after_ready(vec![Act::Flood]),
            ProvisionError::BadAnswer,
        ),
        (
            "a line without an end",
            after_ready(vec![out("min-node 1\n"), out(&"x".repeat(5000)), Act::Hang]),
            ProvisionError::BadAnswer,
        ),
        (
            "done, yet the command failed",
            after_ready(vec![
                out(&format!("min-node 1\nlink {LINK}\ndone\n")),
                Act::Exit(1),
            ]),
            ProvisionError::BadAnswer,
        ),
        (
            "a named reason",
            after_ready(vec![
                out("min-node 1\nstep download\nerror download\n"),
                Act::Exit(1),
            ]),
            ProvisionError::DownloadFailed,
        ),
        (
            "a cut",
            after_ready(vec![out("min-node 1\nstep download\n"), Act::Cut]),
            ProvisionError::Disconnected,
        ),
    ];
    for (name, manner, verdict) in cases {
        assert_eq!(start(manner).await.install().await, Err(verdict), "{name}");
    }
}

#[tokio::test]
async fn silence_and_a_cancel_end_the_wait() {
    // Listens and never says a word.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hung = start(Manner {
        work: vec![Act::Hang],
        ..Manner::default()
    })
    .await;
    let short = Duration::from_millis(400);
    let mut server = hung.server.clone();
    server.port = silent.local_addr().unwrap().port();
    server.limits.handshake = short;
    assert_eq!(server_key(&server).await, Err(ProvisionError::TimedOut));

    let mut request = hung.request();
    request.server.limits.install = short;
    assert_eq!(go(request).await, Err(ProvisionError::TimedOut));

    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let at = Instant::now();
    let on_step = move |step| {
        if step == Step::Prepare {
            stop.cancel();
        }
    };
    let ended = install(hung.request(), on_step, cancel).await;
    assert_eq!(ended, Err(ProvisionError::Cancelled));
    assert!(at.elapsed() < Duration::from_secs(3), "{:?}", at.elapsed());

    // Nobody listens there; something else than SSH does.
    drop(silent);
    assert_eq!(server_key(&server).await, Err(ProvisionError::Unreachable));
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    server.port = web.local_addr().unwrap().port();
    server.limits.handshake = Duration::from_secs(5);
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let (mut stream, _) = web.accept().await.unwrap();
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await
            .ok();
    });
    assert_eq!(server_key(&server).await, Err(ProvisionError::NotSsh));
}

#[tokio::test]
async fn what_would_break_out_of_the_command_is_refused_before_the_network() {
    let s = start(Manner::default()).await;
    for host in ["", "-oProxy", "a b", "a\"b", "a'b", "$(id)", "a\nb", "a;b"] {
        let mut request = s.request();
        request.server.host = host.into();
        assert_eq!(
            go(request).await,
            Err(ProvisionError::BadRequest),
            "{host:?}"
        );
    }
    let mut request = s.request();
    request.user = "a\nb".into();
    assert_eq!(go(request).await, Err(ProvisionError::BadRequest));
    assert!(s.heard.lock().unwrap().logins.is_empty());
}

#[tokio::test]
async fn neither_the_log_nor_debug_names_the_person_or_the_secrets() {
    let mut s = start(with_sudo({
        let mut work = vec![Act::Err(PROMPT.into()), Act::Input(5), out("min-ready 1\n")];
        work.push(Act::Input(PASSWORD.len() + 1 + script_len()));
        work.extend(installed().into_iter().skip(2));
        work
    }))
    .await;
    s.server.host = "localhost".into();
    let request = s.request();
    let shown = format!("{request:?} {:?} {:?}", request.login, request.server);
    let done = go(request).await.unwrap();
    let key = server_key(&s.server).await.unwrap();
    let shown = format!("{shown} {done:?} {key:?}");
    let log = String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned();
    // Proof that the capture hears both this crate and russh.
    assert!(log.contains("node installed over SSH") && log.contains("russh"));
    let host_key = s.fingerprint.trim_start_matches("SHA256:");
    for secret in [
        PASSWORD,
        SUDO_PASSWORD,
        USER,
        host_key,
        LINK,
        "abababab",
        "localhost",
    ] {
        assert!(!shown.contains(secret), "Debug shows {secret}: {shown}");
        let line = log
            .lines()
            .find(|l| l.contains(secret) && !l.contains("russh::server"));
        assert!(line.is_none(), "the log shows {secret}: {line:?}");
    }
}
