//! Error type for the whole crate.

use std::io;

/// Anything the proxy can fail on, with one place for the messages.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The host TPM was required but not configured.
    #[error("no host TPM configured")]
    NoHostTpm,
    /// Relay mode needs swtpm, and no data socket was installed.
    #[error("no swtpm behind the proxy")]
    NoSwtpm,
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
