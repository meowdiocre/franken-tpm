//! TPM backends: the two places a command can end up.
//!
//! [TpmChannel] and [HostDevice] are the seams the router and the tests
//! share. The `swtpm` backend owns the data socket to the emulator; `host`
//! owns the shared `/dev/tpmrm0` descriptor for the life of the process: the
//! device flushes transient objects when its fd closes, so reopening per
//! command would destroy the AK between Create and ActivateCredential.

mod host;
mod swtpm;

pub use host::{HostTpm, SessionTracker};
pub use swtpm::Swtpm;

/// One TPM command in, one TPM response out.
pub trait TpmChannel {
    /// Send `cmd` and return the backend's full response frame.
    fn roundtrip(&mut self, cmd: &[u8]) -> crate::error::Result<Vec<u8>>;
}

/// A host TPM, including the session bookkeeping the device needs.
///
/// Separate from [TpmChannel] because the host device cannot save session
/// contexts. The router goes through `start_auth_session`, which recycles the
/// oldest session when the table is full.
pub trait HostDevice {
    /// Send `cmd` and return the device's full response frame.
    fn roundtrip(&mut self, cmd: &[u8]) -> crate::error::Result<Vec<u8>>;
    /// StartAuthSession, recycling the oldest handed-out session when the
    /// device reports no memory for another one.
    fn start_auth_session(&mut self, cmd: &[u8]) -> crate::error::Result<Vec<u8>>;
    /// Forget a session handle the guest flushed.
    fn forget_session(&mut self, handle: u32);
}
