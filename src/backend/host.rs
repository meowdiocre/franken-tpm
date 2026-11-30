//! The host TPM backend and the session-slot tracker.
//!
//! `/dev/tpmrm0` is opened once for the life of the proxy: the device
//! flushes transient objects when its fd closes, so opening per command
//! would destroy the AK between Create and ActivateCredential.

use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use crate::error::Result;
use crate::tpm::{FRAME_MIN, flush_context_cmd, read_public_cmd, resp_code, EK_PERSISTENT};

use super::HostDevice;

/// TPM_RC_OBJECT_MEMORY and TPM_RC_SESSION_MEMORY.
const RC_OBJECT_MEMORY: u32 = 0x903;
const RC_SESSION_MEMORY: u32 = 0x904;

/// The host TPM device, held open for the process lifetime.
pub struct HostTpm {
    dev: fs::File,
    /// Session handles handed to the guest, oldest first.
    sessions: SessionTracker,
}

impl HostTpm {
    /// Open the device and read the persistent EK's public area.
    ///
    /// Returns the backend and the EK public bytes. A missing EK is not
    /// fatal: the proxy still runs, it just cannot answer CreatePrimary
    /// with the manufacturer key.
    pub fn open(path: &Path) -> Result<(Self, Option<Vec<u8>>)> {
        let mut dev = fs::OpenOptions::new().read(true).write(true).open(path)?;
        let ek = match read_ek_public(&mut dev) {
            Ok(p) => {
                log::info!("host EK at 0x{EK_PERSISTENT:08x}: {} byte public", p.len());
                Some(p)
            }
            Err(e) => {
                log::warn!("cannot read the host EK: {e}");
                None
            }
        };
        Ok((
            Self {
                dev,
                sessions: SessionTracker::default(),
            },
            ek,
        ))
    }

    /// One command to the device, no recycling logic.
    fn call(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        self.dev.write_all(cmd)?;
        let mut head = [0u8; FRAME_MIN];
        self.dev.read_exact(&mut head)?;
        let size = u32::from_be_bytes([head[2], head[3], head[4], head[5]]);
        let mut buf = vec![0u8; size as usize];
        buf[..FRAME_MIN].copy_from_slice(&head);
        self.dev.read_exact(&mut buf[FRAME_MIN..])?;
        Ok(buf)
    }

    /// A StartAuthSession, recycling the oldest handed-out session when the
    /// device refuses for lack of memory.
    ///
    /// The host fTPM cannot save session contexts (TPM2_ContextSave returns
    /// vendor code 0x1DA), so the guest's TPM stack fills the three session
    /// slots and never frees them. When a new session is refused, flush the
    /// oldest one we handed out and try again.
    pub fn start_auth_session(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let mut resp = self.call(cmd)?;
        if matches!(resp_code(&resp), RC_OBJECT_MEMORY | RC_SESSION_MEMORY) {
            if let Some(handle) = self.sessions.oldest() {
                log::info!("session slots full, recycling 0x{handle:08x}");
                let _ = self.call(&flush_context_cmd(handle));
                resp = self.call(cmd)?;
            }
        }
        if resp_code(&resp) == 0 && resp.len() >= 14 {
            let handle = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);
            self.sessions.remember(handle);
        }
        Ok(resp)
    }

    /// Forget a handle the guest flushed.
    pub fn forget_session(&mut self, handle: u32) {
        self.sessions.forget(handle);
    }
}

impl HostDevice for HostTpm {
    fn roundtrip(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        self.call(cmd)
    }

    fn start_auth_session(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        HostTpm::start_auth_session(self, cmd)
    }

    fn forget_session(&mut self, handle: u32) {
        HostTpm::forget_session(self, handle);
    }
}

/// Read the `TPMT_PUBLIC` of the persistent EK over the shared fd.
fn read_ek_public(dev: &mut fs::File) -> std::io::Result<Vec<u8>> {
    let r = roundtrip_file(dev, &read_public_cmd(EK_PERSISTENT))?;
    let short = || std::io::Error::new(std::io::ErrorKind::InvalidData, "short ReadPublic");
    if r.len() < 12 {
        return Err(short());
    }
    let psz = u16::from_be_bytes([r[10], r[11]]) as usize;
    if r.len() < 12 + psz {
        return Err(short());
    }
    Ok(r[12..12 + psz].to_vec())
}

/// One command/response over a `File` handle.
fn roundtrip_file(f: &mut fs::File, cmd: &[u8]) -> std::io::Result<Vec<u8>> {
    f.write_all(cmd)?;
    let mut head = [0u8; FRAME_MIN];
    f.read_exact(&mut head)?;
    let size = u32::from_be_bytes([head[2], head[3], head[4], head[5]]);
    let mut buf = vec![0u8; size as usize];
    buf[..FRAME_MIN].copy_from_slice(&head);
    f.read_exact(&mut buf[FRAME_MIN..])?;
    Ok(buf)
}

/// How many handed-out session handles to remember before dropping the
/// oldest. The device has three slots; eight covers every guest stack that
/// recycles honestly while still bounding the queue.
const SESSION_MEMORY: usize = 8;

/// Session handles handed to the guest, oldest first.
#[derive(Debug, Default)]
pub struct SessionTracker {
    handles: VecDeque<u32>,
}

impl SessionTracker {
    /// Record a handle the device handed out.
    pub fn remember(&mut self, handle: u32) {
        self.handles.push_back(handle);
        while self.handles.len() > SESSION_MEMORY {
            self.handles.pop_front();
        }
    }

    /// Drop a handle the guest flushed.
    pub fn forget(&mut self, handle: u32) {
        self.handles.retain(|h| *h != handle);
    }

    /// The oldest handed-out handle, removed from the queue.
    pub fn oldest(&mut self) -> Option<u32> {
        self.handles.pop_front()
    }

    /// Handles currently remembered, oldest first.
    pub fn remembered(&self) -> impl Iterator<Item = u32> + '_ {
        self.handles.iter().copied()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn tracker_remembers_in_order_and_bounds_memory() {
        let mut t = SessionTracker::default();
        for h in 1..=10u32 {
            t.remember(h);
        }
        assert_eq!(t.remembered().collect::<Vec<_>>(), vec![3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn tracker_oldest_returns_and_removes() {
        let mut t = SessionTracker::default();
        t.remember(0x100);
        t.remember(0x200);
        assert_eq!(t.oldest(), Some(0x100));
        assert_eq!(t.oldest(), Some(0x200));
        assert_eq!(t.oldest(), None);
    }

    #[test]
    fn tracker_forget_drops_only_that_handle() {
        let mut t = SessionTracker::default();
        t.remember(1);
        t.remember(2);
        t.remember(3);
        t.forget(2);
        assert_eq!(t.remembered().collect::<Vec<_>>(), vec![1, 3]);
    }

    #[test]
    fn tracker_oldest_is_none_when_empty() {
        let mut t = SessionTracker::default();
        assert_eq!(t.oldest(), None);
    }
}
