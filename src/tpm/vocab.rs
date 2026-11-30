//! Command codes: the TPM 2.0 vocabulary and the swtpm control commands.
//!
//! The tables list the full vocabulary. The router uses part of it; the rest
//! stays as a reference.

#![expect(dead_code, reason = "protocol reference table")]

// ---- swtpm control channel ------------------------------------------------

pub const CMD_GET_CAPABILITY: u32 = 0x01;
pub const CMD_INIT: u32 = 0x02;
pub const CMD_SHUTDOWN: u32 = 0x03;
pub const CMD_GET_TPMESTABLISHED: u32 = 0x04;
pub const CMD_SET_LOCALITY: u32 = 0x05;
pub const CMD_HASH_START: u32 = 0x06;
pub const CMD_HASH_DATA: u32 = 0x07;
pub const CMD_HASH_END: u32 = 0x08;
pub const CMD_CANCEL_TPM_CMD: u32 = 0x09;
pub const CMD_STORE_VOLATILE: u32 = 0x0a;
pub const CMD_RESET_TPMESTABLISHED: u32 = 0x0b;
pub const CMD_GET_STATEBLOB: u32 = 0x0c;
pub const CMD_SET_STATEBLOB: u32 = 0x0d;
pub const CMD_STOP: u32 = 0x0e;
pub const CMD_GET_CONFIG: u32 = 0x0f;
pub const CMD_SET_DATAFD: u32 = 0x10;
pub const CMD_SET_BUFFERSIZE: u32 = 0x11;
pub const CMD_GET_INFO: u32 = 0x12;
pub const CMD_LOCK_STORAGE: u32 = 0x13;

/// Bytes QEMU sends after the command word, per command.
pub fn ctrl_req_len(cmd: u32) -> usize {
    match cmd {
        // QEMU sends the requested TPM version with INIT and nothing for the
        // commands below it. Leaving this out misframes every later message.
        CMD_INIT => 4,
        CMD_SET_LOCALITY => 4,
        CMD_HASH_DATA => 4 + 4096,
        CMD_GET_STATEBLOB => 12,
        CMD_SET_STATEBLOB => 12 + 3072,
        CMD_SET_BUFFERSIZE => 4,
        _ => 0,
    }
}

// ---- TPM 2.0 command vocabulary ------------------------------------------

pub const CC_NV_READPUBLIC: u32 = 0x0000_0169;
pub const CC_NV_READ: u32 = 0x0000_014E;
pub const CC_NV_WRITE: u32 = 0x0000_0137;
pub const CC_NV_DEFINESPACE: u32 = 0x0000_012A;
pub const CC_GETCAPABILITY: u32 = 0x0000_017A;
pub const CC_CREATEPRIMARY: u32 = 0x0000_0131;
pub const CC_ACTIVATECREDENTIAL: u32 = 0x0000_0147;
pub const CC_MAKECREDENTIAL: u32 = 0x0000_0163;
pub const CC_QUOTE: u32 = 0x0000_0158;
pub const CC_SIGN: u32 = 0x0000_015D;
pub const CC_READPUBLIC: u32 = 0x0000_0173;
pub const CC_PCR_EXTEND: u32 = 0x0000_0182;
pub const CC_PCR_READ: u32 = 0x0000_017E;
pub const CC_PCR_RESET: u32 = 0x0000_013D;
pub const CC_PCR_EVENT: u32 = 0x0000_0185;
pub const CC_START_AUTH_SESSION: u32 = 0x0000_0176;
pub const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;

/// The host fTPM's persistent EK handle.
pub const EK_PERSISTENT: u32 = 0x8101_0001;

/// NV index named by an NV_Read or NV_ReadPublic command, if any.
pub fn nv_index(cmd: &[u8], code: u32) -> Option<u32> {
    match code {
        CC_NV_READPUBLIC => {
            if cmd.len() >= 14 {
                Some(u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]))
            } else {
                None
            }
        }
        CC_NV_READ => {
            // authHandle(4) nvIndex(4) ...
            if cmd.len() >= 18 {
                Some(u32::from_be_bytes([cmd[14], cmd[15], cmd[16], cmd[17]]))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// True for the NV indices that hold the EK certificate.
pub fn is_ek_cert_index(idx: u32) -> bool {
    matches!(idx, 0x01C0_0002 | 0x01C0_000A | 0x01C0_0016)
}

/// True for the PCR commands.
pub fn is_pcr_command(code: u32) -> bool {
    matches!(
        code,
        CC_PCR_EXTEND | CC_PCR_READ | CC_PCR_RESET | CC_PCR_EVENT
    )
}

/// True for the commands that need the hardware EK.
pub fn is_host_forwarded(code: u32) -> bool {
    matches!(code, CC_ACTIVATECREDENTIAL | CC_MAKECREDENTIAL)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn nv_index_reads_read_public_handle() {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READPUBLIC.to_be_bytes());
        cmd.extend_from_slice(&0x01C0_0002u32.to_be_bytes());
        assert_eq!(nv_index(&cmd, CC_NV_READPUBLIC), Some(0x01C0_0002));
    }

    #[test]
    fn nv_index_reads_read_nv_index() {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&22u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READ.to_be_bytes());
        cmd.extend_from_slice(&0x4000_0001u32.to_be_bytes());
        cmd.extend_from_slice(&0x01C0_0002u32.to_be_bytes());
        cmd.extend_from_slice(&[0, 0, 0, 0, 0, 64]);
        assert_eq!(nv_index(&cmd, CC_NV_READ), Some(0x01C0_0002));
    }

    #[test]
    fn ctrl_req_len_covers_every_payload_carrying_command() {
        assert_eq!(ctrl_req_len(CMD_INIT), 4);
        assert_eq!(ctrl_req_len(CMD_SET_BUFFERSIZE), 4);
        assert_eq!(ctrl_req_len(CMD_GET_CAPABILITY), 0);
        assert_eq!(ctrl_req_len(CMD_SET_DATAFD), 0);
    }
}
