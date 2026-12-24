// SPDX-License-Identifier: Apache-2.0
//! Why a node was not installed. A kind and nothing else: neither the server's
//! words nor the person's address and login reach an error text.

/// The reason of a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProvisionError {
    /// The address, login or port cannot be one.
    #[error("the address, port or login is malformed")]
    BadRequest,
    /// Nothing answers at the address.
    #[error("the server does not answer")]
    Unreachable,
    /// Something answers, but no SSH session came of it.
    #[error("no SSH server at the address")]
    NotSsh,
    /// The server has no post-quantum key exchange and the caller did not
    /// allow a classical one. Nothing was sent.
    #[error("the server has no post-quantum key exchange")]
    NoPostQuantum,
    /// The host key is not the expected one. Nothing was sent.
    #[error("the server's host key is not the expected one")]
    HostKeyChanged,
    /// The password was refused.
    #[error("the password was refused")]
    WrongPassword,
    /// The server takes no passwords.
    #[error("the server does not take passwords")]
    PasswordLoginOff,
    /// The key was refused.
    #[error("the key was refused")]
    KeyRejected,
    /// The text is not a private key this crate reads.
    #[error("not a readable private key")]
    KeyUnreadable,
    /// The key is encrypted and its passphrase is missing or wrong.
    #[error("the key needs its passphrase")]
    KeyNeedsPassphrase,
    /// The server asks for one more factor.
    #[error("the server asks for another factor")]
    MoreAuthNeeded,
    /// The server wants the password changed first.
    #[error("the password has to be changed first")]
    PasswordExpired,
    /// `sudo` asks for a password and there is none.
    #[error("sudo needs a password")]
    SudoPasswordNeeded,
    /// `sudo` refused the password.
    #[error("sudo refused the password")]
    SudoWrongPassword,
    /// The login cannot become root.
    #[error("the login may not become root")]
    SudoRefused,
    /// The system is not one the installer supports.
    #[error("the system is not supported")]
    Unsupported,
    /// There are no published builds yet.
    #[error("no published builds yet")]
    NoRelease,
    /// The server could not download the node.
    #[error("the server could not download the node")]
    DownloadFailed,
    /// The build failed its check; nothing is installed.
    #[error("the build failed its check")]
    BadRelease,
    /// The node did not start.
    #[error("the node did not start")]
    NodeDidNotStart,
    /// Another installation is still running there.
    #[error("another installation is running")]
    Busy,
    /// The installer stopped for a reason without a name of its own.
    #[error("the installation failed")]
    InstallFailed,
    /// The connection was cut.
    #[error("the connection was cut")]
    Disconnected,
    /// A step took longer than its limit.
    #[error("no answer in time")]
    TimedOut,
    /// The answer is not our installer's, or there is too much of it.
    #[error("the answer makes no sense")]
    BadAnswer,
    /// The caller cancelled.
    #[error("cancelled")]
    Cancelled,
}
