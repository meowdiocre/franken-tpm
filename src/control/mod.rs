//! The swtpm control channel: SCM_RIGHTS plumbing and the two control loops.
//!
//! QEMU hands the data-channel socket over as ancillary data on the control
//! channel, so the proxy speaks `sendmsg`/`recvmsg` directly. `nix` owns the
//! cmsg layout; the only `unsafe` is taking ownership of a received fd.

mod protocol;
mod relay;

pub use protocol::{recv_with_fd, send_with_fd};
pub use relay::{control_loop, control_loop_host, pump};

use crate::tpm::ctrl_req_len;

/// One control message received from QEMU: the command word, its payload,
/// and the fd if the command carried one.
pub struct CtrlMsg {
    pub cmd: u32,
    pub payload: Vec<u8>,
    pub fd: Option<std::os::fd::OwnedFd>,
}

/// Read one control message from QEMU.
pub fn read_ctrl(sock: std::os::fd::BorrowedFd<'_>) -> Option<CtrlMsg> {
    let (head, fd) = recv_with_fd(sock, 4).ok()?;
    if head.len() < 4 {
        return None;
    }
    let cmd = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let req = ctrl_req_len(cmd);
    let (payload, fd2) = if req > 0 {
        recv_with_fd(sock, req).ok()?
    } else {
        (Vec::new(), fd)
    };
    Some(CtrlMsg {
        cmd,
        payload,
        fd: fd2,
    })
}
