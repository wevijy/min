// SPDX-License-Identifier: Apache-2.0
//! What runs on the server: a look around, then our installer as root.

use bytes::Bytes;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::protocol::{Lines, Transcript};
use crate::session::{read_key, Command, Output, Session};
use crate::{InstallRequest, Installed, Login, ProvisionError, Secret, Step};

/// The installer the app carries: trusted through the app's own signature.
pub(crate) const INSTALLER: &str = include_str!("../../../deploy/install.sh");

/// What the login may do. A login shell may be fish or csh and print a
/// greeting: hence `/bin/sh`, no `!` and no backslash, and a line of our own
/// to find the answer by.
const PROBE: &str = "/bin/sh -c 'u=$(id -u); b=no; [ -x /bin/bash ] && b=yes; s=none; \
    if [ \"$u\" = 0 ]; then s=free; elif command -v sudo >/dev/null 2>&1; then s=ask; \
    sudo -k -n true </dev/null >/dev/null 2>&1 && s=free; fi; echo; echo \"min-probe $u $b $s\"'";
const PROBE_MARK: &str = "min-probe ";

/// `sudo` prints it when it wants the password, so the password is never sent
/// to anything that did not ask.
const SUDO_PROMPT: &str = "min-sudo-password:";
/// The shell that takes the script is ready, as root.
const READY: &str = "min-ready 1";
/// What `sshd` says when the login's password has to be changed first.
const EXPIRED: &str = "Password change required";
/// The last bytes of stderr kept to look for the phrases above in.
const TAIL_MAX: usize = 2048;

/// How the login becomes root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Root {
    /// It is root, or `sudo` asks for nothing.
    Free { sudo: bool },
    /// `sudo` asks for a password.
    Ask,
}

pub(crate) async fn run(
    request: InstallRequest,
    on_step: &(impl Fn(Step) + Send + Sync),
) -> Result<Installed, ProvisionError> {
    request.check()?;
    // Before the network: a wrong key file needs no server to be told.
    let key = match &request.login {
        Login::Key {
            private_key,
            passphrase,
        } => Some(read_key(private_key, passphrase.as_ref()).await?),
        Login::Password(_) => None,
    };
    on_step(Step::Connect);
    let mut session =
        Session::open(&request.server, Some(request.fingerprint.trim().to_owned())).await?;
    on_step(Step::Login);
    session.login(&request.user, &request.login, key).await?;
    on_step(Step::Prepare);
    let limits = request.server.limits;
    let root = tokio::time::timeout(limits.login, probe(&session))
        .await
        .unwrap_or(Err(ProvisionError::TimedOut))?;
    let password = match root {
        Root::Free { .. } => None,
        Root::Ask => Some(
            request
                .sudo_secret()
                .ok_or(ProvisionError::SudoPasswordNeeded)?,
        ),
    };
    let work = async {
        let mut command = session.run(&bootstrap(&request, root)?).await?;
        let lines = become_root(&mut command, password).await?;
        command
            .send(Bytes::from_static(INSTALLER.as_bytes()))
            .await?;
        command.end_input().await?;
        follow(&mut command, lines, on_step).await
    };
    let done = tokio::time::timeout(limits.install, work)
        .await
        .unwrap_or(Err(ProvisionError::TimedOut))?;
    session.close().await;
    Ok(done)
}

/// Looks at the login: who it is, how it becomes root, whether there is bash.
async fn probe(session: &Session) -> Result<Root, ProvisionError> {
    let mut command = session.run(PROBE).await?;
    let mut lines = Lines::default();
    let mut tail = Tail::default();
    let mut answer = None;
    loop {
        match command.next().await? {
            Output::Out(data) => {
                for line in lines.feed(&data)? {
                    if let Some(rest) = line.strip_prefix(PROBE_MARK) {
                        answer = Some(rest.to_owned());
                    }
                }
            }
            Output::Err(data) => tail.push(&data),
            Output::End(_) => break,
        }
    }
    if tail.count(EXPIRED) > 0 {
        return Err(ProvisionError::PasswordExpired);
    }
    let answer = answer.ok_or(ProvisionError::BadAnswer)?;
    let words: Vec<&str> = answer.split(' ').collect();
    let [uid, bash, sudo] = words[..] else {
        return Err(ProvisionError::BadAnswer);
    };
    match (bash, sudo) {
        ("no", _) => Err(ProvisionError::Unsupported),
        (_, "none") => Err(ProvisionError::SudoRefused),
        (_, "free") => Ok(Root::Free { sudo: uid != "0" }),
        (_, "ask") => Ok(Root::Ask),
        _ => Err(ProvisionError::BadAnswer),
    }
}

/// The command that takes the installer from its input, checks that it came
/// whole and runs it. Cut in the middle of the script it runs nothing.
fn bootstrap(request: &InstallRequest, root: Root) -> Result<String, ProvisionError> {
    let host = request.server.bare_host()?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mut args = format!(
        "install --yes --machine --role {} --lang {} --host \"{host}\"",
        request.role.name(),
        request.language.name()
    );
    if let Some(port) = request.node_port {
        args.push_str(&format!(" --port {port}"));
    }
    let release = request.release.as_ref().map_or(String::new(), |r| {
        format!("MIN_NODE_URL=\"{}\" MIN_NODE_KEY=\"{}\" ", r.url, r.key)
    });
    let sum = hex::encode(Sha256::digest(INSTALLER.as_bytes()));
    let script = format!(
        "umask 077; d=$(mktemp -d) || exit 1; trap \"rm -rf $d\" EXIT; echo; echo \"{READY}\"; \
         head -c {} > \"$d/install.sh\"; \
         echo \"{sum}  $d/install.sh\" | sha256sum -c --status - || exit 1; \
         {release}bash \"$d/install.sh\" {args} < /dev/null",
        INSTALLER.len()
    );
    let sudo = match root {
        Root::Free { sudo: false } => String::new(),
        Root::Free { sudo: true } => "sudo -k -n -- ".to_owned(),
        Root::Ask => format!("sudo -k -S -p \"{SUDO_PROMPT}\" -- "),
    };
    Ok(format!("{sudo}/bin/bash -c '{script}'"))
}

/// Waits for the root shell, answering `sudo` once. What it had already read
/// past the ready line stays in the returned splitter.
async fn become_root(
    command: &mut Command,
    password: Option<&Secret>,
) -> Result<Lines, ProvisionError> {
    let mut lines = Lines::default();
    let mut tail = Tail::default();
    let mut answered = false;
    loop {
        match command.next().await? {
            Output::Out(data) => {
                // The shell waits for the script now: nothing can follow.
                if lines.feed(&data)?.iter().any(|l| l == READY) {
                    return Ok(lines);
                }
            }
            Output::Err(data) => {
                tail.push(&data);
                let asked = tail.count(SUDO_PROMPT);
                if asked > 1 {
                    return Err(ProvisionError::SudoWrongPassword);
                }
                if asked == 1 && !answered {
                    let password = password.ok_or(ProvisionError::SudoPasswordNeeded)?;
                    let line = Zeroizing::new(format!("{}\n", password.expose()).into_bytes());
                    command.send(Bytes::from_owner(line)).await?;
                    answered = true;
                }
            }
            Output::End(_) => {
                // A `sudo` that gives one try only.
                let wrong = tail.count("incorrect password") > 0;
                return Err(if wrong {
                    ProvisionError::SudoWrongPassword
                } else {
                    ProvisionError::SudoRefused
                });
            }
        }
    }
}

/// Reads the installer to its end.
async fn follow(
    command: &mut Command,
    mut lines: Lines,
    on_step: &(impl Fn(Step) + Send + Sync),
) -> Result<Installed, ProvisionError> {
    let mut transcript = Transcript::default();
    loop {
        match command.next().await? {
            Output::Out(data) => {
                for line in lines.feed(&data)? {
                    if let Some(step) = transcript.line(&line)? {
                        on_step(step);
                    }
                }
            }
            // Its words are for a person at the terminal.
            Output::Err(_) => {}
            Output::End(status) => return transcript.finish(status == Some(0)),
        }
    }
}

/// The end of stderr, to look for a phrase that comes in pieces.
#[derive(Default)]
struct Tail(Vec<u8>);

impl Tail {
    fn push(&mut self, data: &[u8]) {
        self.0.extend_from_slice(data);
        let extra = self.0.len().saturating_sub(TAIL_MAX);
        self.0.drain(..extra);
    }

    fn count(&self, phrase: &str) -> usize {
        String::from_utf8_lossy(&self.0).matches(phrase).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_phrase_in_pieces_is_found_and_the_tail_is_bounded() {
        let mut tail = Tail::default();
        tail.push(&[b'x'; 3 * TAIL_MAX]);
        for piece in ["min-su", "do-pass", "word:"] {
            assert_eq!(tail.count(SUDO_PROMPT), 0);
            tail.push(piece.as_bytes());
        }
        assert_eq!(tail.count(SUDO_PROMPT), 1);
        assert_eq!(tail.0.len(), TAIL_MAX);
    }
}
