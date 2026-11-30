//! The swtpm backend: one Unix socket, one command per round trip.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use crate::error::Result;
use crate::tpm::{FRAME_MAX, FRAME_MIN};

use super::TpmChannel;

/// A connected swtpm data socket.
pub struct Swtpm {
    stream: UnixStream,
}

impl Swtpm {
    /// Wrap the data socket the control channel negotiated.
    pub fn new(stream: UnixStream) -> Self {
        Self { stream }
    }

    fn trace(&self, prefix: &str, bytes: &[u8]) {
        if log::log_enabled!(log::Level::Trace) {
            let head = bytes
                .iter()
                .take(12)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            log::trace!(
                "{prefix} fd={} {} bytes {head}",
                self.stream.as_raw_fd(),
                bytes.len()
            );
        }
    }
}

impl TpmChannel for Swtpm {
    fn roundtrip(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        self.trace("swtpm<- ", cmd);
        self.stream.write_all(cmd)?;
        self.stream.flush()?;
        let mut head = [0u8; FRAME_MIN];
        self.stream.read_exact(&mut head)?;
        let size = u32::from_be_bytes([head[2], head[3], head[4], head[5]]);
        if !(FRAME_MIN as u32..=FRAME_MAX as u32).contains(&size) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad resp size").into());
        }
        let mut buf = vec![0u8; size as usize];
        buf[..FRAME_MIN].copy_from_slice(&head);
        self.stream.read_exact(&mut buf[FRAME_MIN..])?;
        self.trace("swtpm-> ", &buf);
        Ok(buf)
    }
}
