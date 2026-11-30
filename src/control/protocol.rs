//! `sendmsg`/`recvmsg` with at most one SCM_RIGHTS fd, via `nix`.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use libc;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg,
};
// The cmsg buffer-sizing macro is exported at the crate root.
use nix::cmsg_space;

/// Receive exactly `n` bytes and at most one attached fd.
///
/// A short buffer means the peer closed the connection.
pub fn recv_with_fd(fd: BorrowedFd<'_>, n: usize) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let mut buf = vec![0u8; n];
    let mut cmsg = cmsg_space!([std::os::fd::RawFd; 1]);
    let (bytes, fds) = {
        let mut iov = [io::IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            fd.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::MSG_WAITALL,
        )
        .map_err(errno_to_io)?;
        // Copy the received fds out while the borrow is still live, so the
        // whole RecvMsg can drop before buf is touched again.
        let mut fds = Vec::new();
        let cmsgs = msg.cmsgs().map_err(errno_to_io)?;
        for received in cmsgs {
            if let ControlMessageOwned::ScmRights(rights) = received
                && let Some(first) = rights.first()
            {
                fds.push(*first);
            }
        }
        (msg.bytes, fds)
    };
    buf.truncate(bytes);

    let out_fd = fds.first().map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) });
    if fds.len() > 1 {
        // Close the extras: the protocol carries at most one fd.
        for fd in &fds[1..] {
            // SAFETY: closing a received raw fd is the only way to release it.
            unsafe { libc_close(*fd) };
        }
    }
    Ok((buf, out_fd))
}

/// Send `data` with `fd` attached as SCM_RIGHTS.
pub fn send_with_fd(sock: BorrowedFd<'_>, data: &[u8], fd: BorrowedFd<'_>) -> io::Result<()> {
    let iov = [io::IoSlice::new(data)];
    let msg = [ControlMessage::ScmRights(&[fd.as_raw_fd()])];
    sendmsg::<()>(sock.as_raw_fd(), &iov, &msg, MsgFlags::empty(), None)
        .map(|_| ())
        .map_err(errno_to_io)
}

/// Close a raw fd received via SCM_RIGHTS.
unsafe fn libc_close(fd: std::os::fd::RawFd) {
    unsafe { libc::close(fd) };
}

fn errno_to_io(e: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

#[cfg(test)]
mod test {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn send_and_receive_one_fd_across_a_socketpair() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let (data_fd, _data_peer) = std::os::unix::net::UnixStream::pair().unwrap();

        send_with_fd(a.as_fd(), b"hello", data_fd.as_fd()).unwrap();

        let (bytes, fd) = recv_with_fd(b.as_fd(), 5).unwrap();
        assert_eq!(bytes, b"hello");
        // The received fd is a live socket end.
        let _received: OwnedFd = fd.expect("fd should have been received");
    }

    #[test]
    fn recv_without_fd_returns_none_fd() {
        let (mut a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        io::Write::write_all(&mut a, b"1234").unwrap();
        let (bytes, fd) = recv_with_fd(b.as_fd(), 4).unwrap();
        assert_eq!(bytes, b"1234");
        assert!(fd.is_none());
    }
}
