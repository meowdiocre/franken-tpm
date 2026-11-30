//! TPM 2.0 wire framing: the 10-byte header and one command per read.

use std::io::{self, Read};

use super::vocab::CC_READPUBLIC;

/// Smallest and largest frame size the proxy accepts.
pub const FRAME_MIN: usize = 10;
pub const FRAME_MAX: usize = 4096;

/// Parsed command header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Total frame size, including the header.
    pub size: usize,
    /// Command code, bytes 6..10.
    pub code: u32,
}

/// Header of a well-formed command, or `None` when the size is wrong.
pub fn parse_header(cmd: &[u8]) -> Option<Header> {
    if cmd.len() < FRAME_MIN {
        return None;
    }
    let size = u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]);
    if !frame_size_ok(size) {
        return None;
    }
    Some(Header {
        size: size as usize,
        code: u32::from_be_bytes([cmd[6], cmd[7], cmd[8], cmd[9]]),
    })
}

/// True when `size` is a plausible TPM frame size.
fn frame_size_ok(size: u32) -> bool {
    (FRAME_MIN as u32..=FRAME_MAX as u32).contains(&size)
}

/// Read one TPM command from a stream. Returns `None` on clean EOF.
pub fn read_cmd(s: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0u8; FRAME_MIN];
    match s.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let size = u32::from_be_bytes([head[2], head[3], head[4], head[5]]);
    if !frame_size_ok(size) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad size"));
    }
    let mut buf = vec![0u8; size as usize];
    buf[..FRAME_MIN].copy_from_slice(&head);
    s.read_exact(&mut buf[FRAME_MIN..])?;
    Ok(Some(buf))
}

/// Response code of a TPM response, or all-ones when truncated.
pub fn resp_code(resp: &[u8]) -> u32 {
    if resp.len() >= FRAME_MIN {
        u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]])
    } else {
        0xffff_ffff
    }
}

/// A `TPM2_ReadPublic` command for a persistent handle.
pub fn read_public_cmd(handle: u32) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(14);
    cmd.extend_from_slice(&0x8001u16.to_be_bytes());
    cmd.extend_from_slice(&14u32.to_be_bytes());
    cmd.extend_from_slice(&CC_READPUBLIC.to_be_bytes());
    cmd.extend_from_slice(&handle.to_be_bytes());
    cmd
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn parse_header_rejects_short_buffers() {
        assert_eq!(parse_header(&[0u8; 9]), None);
    }

    #[test]
    fn parse_header_rejects_out_of_range_sizes() {
        let mut cmd = vec![0x80, 0x01, 0, 0, 0, 9, 0, 0, 0, 0];
        assert_eq!(parse_header(&cmd), None);
        cmd[5] = 0x10;
        cmd.extend_from_slice(&[0u8; 6]);
        assert!(parse_header(&cmd).is_some());
    }

    #[test]
    fn parse_header_reads_size_and_code() {
        let cmd = read_public_cmd(0x8101_0001);
        assert_eq!(
            parse_header(&cmd),
            Some(Header {
                size: 14,
                code: CC_READPUBLIC
            })
        );
    }

    #[test]
    fn read_cmd_returns_none_on_clean_eof() {
        let mut empty: &[u8] = b"";
        assert_eq!(read_cmd(&mut empty).unwrap(), None);
    }

    #[test]
    fn read_cmd_roundtrips_one_command() {
        let cmd = read_public_cmd(0x8101_0001);
        let mut stream: &[u8] = &cmd;
        assert_eq!(read_cmd(&mut stream).unwrap(), Some(cmd.clone()));
        assert_eq!(read_cmd(&mut stream).unwrap(), None);
    }

    #[test]
    fn resp_code_reads_bytes_6_to_10() {
        let cmd = read_public_cmd(1);
        assert_eq!(resp_code(&cmd), CC_READPUBLIC);
    }

    #[test]
    fn resp_code_is_all_ones_when_truncated() {
        assert_eq!(resp_code(&[0u8; 4]), 0xffff_ffff);
    }
}
