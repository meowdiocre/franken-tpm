//! The two control loops and the one data pump.
//!
//! `control_loop` relays to a real swtpm: the control channel is a byte pipe,
//! except `CMD_SET_DATAFD`, where the proxy swaps in its own socketpair end
//! so TPM commands pass through the router. `control_loop_host` answers the
//! control commands itself, with the host TPM behind it. QEMU speaks the same
//! protocol either way.
//!
//! One pump serves both modes: the router's swtpm slot holds the data socket
//! in relay mode and is empty in host-only mode.
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use crate::control::protocol::send_with_fd;
use crate::control::read_ctrl;
use crate::router::Router;
use crate::tpm::{
    CMD_GET_CAPABILITY, CMD_GET_CONFIG, CMD_GET_TPMESTABLISHED, CMD_LOCK_STORAGE,
    CMD_SET_BUFFERSIZE, CMD_SET_DATAFD,
};

/// The smallest command buffer QEMU accepts. A zero-length buffer makes the
/// frontend drop every command.
const BUFFER_DEFAULT: u32 = 4096;
/// swtpm's own minimum, echoed in the SET_BUFFERSIZE reply.
const BUFFER_MIN: u32 = 2808;
/// swtpm's own maximum, echoed in the SET_BUFFERSIZE reply.
const BUFFER_MAX: u32 = 4096;

/// Relay the control channel to swtpm while the data channel goes through
/// the router.
pub fn control_loop(qemu: UnixStream, upstream: &str, router: Arc<Mutex<Router>>) {
    let mut up = match UnixStream::connect(upstream) {
        Ok(s) => s,
        Err(e) => {
            log::error!("cannot reach upstream {upstream}: {e}");
            return;
        }
    };

    // swtpm to QEMU, byte for byte, on its own thread. Replies are never
    // measured or trimmed, so no command can shift the stream.
    match (up.try_clone(), qemu.try_clone()) {
        (Ok(mut src), Ok(mut dst)) => {
            std::thread::spawn(move || {
                let _ = io::copy(&mut src, &mut dst);
            });
        }
        _ => {
            log::error!("cannot clone the control sockets");
            return;
        }
    }

    loop {
        let Some(msg) = read_ctrl(qemu.as_fd()) else { break };
        if msg.cmd == CMD_SET_DATAFD {
            let Some(fd) = msg.fd else {
                log::error!("SET_DATAFD without a data fd");
                break;
            };
            // fd is QEMU's end of the data socketpair.
            let qemu_data = UnixStream::from(fd);
            let (ours, theirs) = match UnixStream::pair() {
                Ok(v) => v,
                Err(e) => {
                    log::error!("socketpair: {e}");
                    break;
                }
            };
            let mut relay_msg = msg.cmd.to_be_bytes().to_vec();
            relay_msg.extend_from_slice(&msg.payload);
            if let Err(e) = send_with_fd(up.as_fd(), &relay_msg, theirs.as_fd()) {
                log::error!("relay SET_DATAFD: {e}");
                break;
            }
            drop(theirs);
            // The proxy's end is the swtpm backend the router talks to.
            match router.lock() {
                Ok(mut guard) => {
                    guard.swtpm = Some(Box::new(crate::backend::Swtpm::new(ours)));
                }
                Err(_) => break,
            }
            let router = Arc::clone(&router);
            std::thread::spawn(move || pump(qemu_data, router));
            continue;
        }

        let mut out = msg.cmd.to_be_bytes().to_vec();
        out.extend_from_slice(&msg.payload);
        if up.write_all(&out).is_err() {
            break;
        }
    }
}

/// Pretend to be swtpm's control channel while every data command goes to
/// the host TPM through the router.
pub fn control_loop_host(mut qemu: UnixStream, router: Arc<Mutex<Router>>) {
    loop {
        let Some(msg) = read_ctrl(qemu.as_fd()) else { break };
        log::debug!("ctl cmd=0x{:02x}", msg.cmd);
        let resp: Vec<u8> = match msg.cmd {
            CMD_GET_CAPABILITY => vec![0, 0, 0, 0, 0, 1, 0xff, 0xff],
            CMD_GET_CONFIG => vec![0, 0, 0, 0, 0, 0, 0, 0],
            CMD_GET_TPMESTABLISHED => vec![0, 0, 0, 0, 0, 0, 0, 0],
            CMD_SET_BUFFERSIZE => set_buffersize_reply(&msg.payload),
            CMD_LOCK_STORAGE => vec![0, 0, 0, 0],
            CMD_SET_DATAFD => match msg.fd {
                Some(f) => {
                    let qemu_data = UnixStream::from(f);
                    let router = Arc::clone(&router);
                    std::thread::spawn(move || pump(qemu_data, router));
                    vec![0, 0, 0, 0]
                }
                None => {
                    log::error!("SET_DATAFD without a data fd");
                    break;
                }
            },
            _ => vec![0, 0, 0, 0],
        };
        if let Err(e) = qemu.write_all(&resp) {
            log::error!("ctl reply failed: {e}");
            break;
        }
    }
}

/// SET_BUFFERSIZE answers with result, size in use, minimum and maximum, and
/// QEMU reads all sixteen bytes. A request of zero is a query, so reply with
/// 4096: echoing zero back leaves a zero-length command buffer and the
/// frontend drops every command.
fn set_buffersize_reply(payload: &[u8]) -> Vec<u8> {
    let want = if payload.len() == 4 {
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
    } else {
        0
    };
    let size = if want == 0 { BUFFER_DEFAULT } else { want };
    let mut v = vec![0u8; 4]; // result
    v.extend_from_slice(&size.to_be_bytes()); // buffersize in use
    v.extend_from_slice(&BUFFER_MIN.to_be_bytes());
    v.extend_from_slice(&BUFFER_MAX.to_be_bytes());
    v
}

/// Pump TPM commands from QEMU through the router until the stream ends.
///
/// Both modes use this; the router holds the backends.
pub fn pump(mut qemu_fd: UnixStream, router: Arc<Mutex<Router>>) {
    let mut qbuf = match qemu_fd.try_clone() {
        Ok(v) => v,
        Err(_) => return,
    };
    loop {
        let cmd = match crate::tpm::read_cmd(&mut qbuf) {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => {
                log::trace!("pump: read {e}");
                break;
            }
        };
        log::trace!(
            "data<- {} bytes {}",
            cmd.len(),
            cmd.iter()
                .take(16)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let resp = {
            let Ok(mut guard) = router.lock() else { break };
            match guard.route(&cmd) {
                Ok(r) => r,
                Err(e) => {
                    log::error!("route error: {e}");
                    break;
                }
            }
        };
        log::trace!("data-> {} bytes", resp.len());
        if qemu_fd.write_all(&resp).is_err() {
            log::error!("data-> write failed");
            break;
        }
        let _ = qemu_fd.flush();
    }
}
