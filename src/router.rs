//! The router: decides, per TPM command, who answers.
//!
//! Routing table, in decision order:
//!
//! | Command | Destination |
//! |---|---|
//! | `NV_ReadPublic`, `NV_Read` on the EK certificate indices | `--ek-cert`, if given |
//! | `CreatePrimary` for an EK on the endorsement hierarchy | the persistent EK public |
//! | `ReadPublic` of the persistent EK handle | the persistent EK public |
//! | `PCR_Extend` on PCR 7 | answered here, never forwarded |
//! | everything else, in `--host-only` mode | the host TPM |
//! | everything else, in relay mode | swtpm |
use crate::backend::HostDevice;
use crate::error::Result;
use crate::tpm::{
    CC_CREATEPRIMARY, CC_FLUSH_CONTEXT, CC_PCR_EXTEND, CC_READPUBLIC, CC_START_AUTH_SESSION,
    EK_PERSISTENT, is_ek_create_primary, is_host_forwarded, is_pcr_command, extends_pcr7,
    pcr_extend_ok, parse_header, read_public_handle, synth_create_primary, synth_nv,
    synth_read_public,
};

/// Which backends are behind the proxy.
///
/// The synthesis steps are the same in both modes; only where everything
/// else goes differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// swtpm answers; the host TPM gets the credential commands only.
    Relay,
    /// No swtpm: the host TPM answers everything that is not synthesized.
    HostOnly,
}

/// The routing state: both backends plus what the proxy serves itself.
pub struct Router {
    /// Which backends are configured.
    pub mode: Mode,
    /// swtpm's data socket, or nothing in `--host-only` mode.
    pub swtpm: Option<Box<dyn crate::backend::TpmChannel + Send>>,
    /// The host TPM device, when `--host-tpm` was given and opened.
    pub host: Option<Box<dyn HostDevice + Send>>,
    /// DER bytes served for the EK NV indices, from `--ek-cert`.
    pub ek_cert: Option<Vec<u8>>,
    /// `TPMT_PUBLIC` of the host's persistent EK, read at startup.
    pub persistent_ek: Option<Vec<u8>>,
}

impl Router {
    /// Route one TPM command to its answer.
    pub fn route(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let Some(h) = parse_header(cmd) else {
            // Not a parseable TPM command: hand it to whatever is behind
            // the proxy untouched, as a transparent relay would.
            return self.forward_unparsed(cmd);
        };
        log::trace!("tpm cc=0x{:08x} size={}", h.code, h.size);

        // 1. EK certificate NV indices.
        if let Some(cert) = &self.ek_cert {
            if let Some(resp) = synth_nv(cmd, h.code, cert) {
                log::debug!("served from --ek-cert");
                return Ok(resp);
            }
        }

        // 2. CreatePrimary for an EK: hand over the persistent one.
        if h.code == CC_CREATEPRIMARY
            && is_ek_create_primary(cmd)
            && let Some(ek) = &self.persistent_ek
        {
            log::debug!("CreatePrimary answered with the persistent EK");
            return Ok(synth_create_primary(ek));
        }

        // 3. ReadPublic of the persistent EK handle.
        if h.code == CC_READPUBLIC && read_public_handle(cmd) == Some(EK_PERSISTENT) {
            if let Some(ek) = &self.persistent_ek {
                log::debug!("ReadPublic answered with the persistent EK");
                return Ok(synth_read_public(ek));
            }
        }

        // 4. PCR 7 stays pinned.
        if h.code == CC_PCR_EXTEND && extends_pcr7(cmd) {
            log::debug!("PCR 7 extend answered without forwarding");
            return Ok(pcr_extend_ok());
        }

        // 5. Everything else depends on what is behind the proxy.
        match self.mode {
            Mode::HostOnly => self.route_host_only(h.code, cmd),
            Mode::Relay => self.route_relay(h.code, cmd),
        }
    }

    /// In `--host-only` the host TPM answers every command that is not
    /// synthesized.
    fn route_host_only(&mut self, code: u32, cmd: &[u8]) -> Result<Vec<u8>> {
        let Some(host) = &mut self.host else {
            return Err(crate::error::Error::NoHostTpm);
        };
        if code == CC_START_AUTH_SESSION {
            return host.start_auth_session(cmd);
        }
        if code == CC_FLUSH_CONTEXT && cmd.len() >= 14 {
            let handle = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]);
            host.forget_session(handle);
        }
        host.roundtrip(cmd)
    }

    /// Relay: swtpm answers, except the credential commands, which need the
    /// hardware EK.
    fn route_relay(&mut self, code: u32, cmd: &[u8]) -> Result<Vec<u8>> {
        if is_host_forwarded(code)
            && let Some(host) = &mut self.host
        {
            log::debug!("forwarded to the host TPM");
            match host.roundtrip(cmd) {
                Ok(r) => return Ok(r),
                // A failing host TPM does not take the relay down: the
                // command falls through to swtpm.
                Err(e) => log::error!("host tpm error: {e}"),
            }
        }
        if is_pcr_command(code) {
            log::debug!("local to swtpm (PCR)");
        }
        self.forward_swtpm(cmd)
    }

    /// Forward to swtpm, or fail when there is none behind the proxy.
    fn forward_swtpm(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        match &mut self.swtpm {
            Some(s) => s.roundtrip(cmd),
            None => Err(crate::error::Error::NoSwtpm),
        }
    }

    /// A command that does not parse still has to go somewhere.
    fn forward_unparsed(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        match self.mode {
            Mode::Relay => self.forward_swtpm(cmd),
            Mode::HostOnly => match &mut self.host {
                Some(h) => h.roundtrip(cmd),
                None => Err(crate::error::Error::NoHostTpm),
            },
        }
    }
}

#[cfg(test)]
mod test {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::tpm::resp_code;
    use crate::tpm::{
        CC_ACTIVATECREDENTIAL, CC_NV_READ, CC_NV_READPUBLIC, CC_PCR_EXTEND, CC_PCR_READ,
    };

    /// A backend that records what it was given and answers with a marker.
    struct Echo {
        sent: Vec<Vec<u8>>,
        marker: u8,
    }

    impl crate::backend::TpmChannel for Echo {
        fn roundtrip(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
            self.sent.push(cmd.to_vec());
            let mut resp = vec![0x80, 0x01, 0, 0, 0, 14, 0, 0, 0, 0, self.marker, 0, 0, 0];
            resp[2..6].copy_from_slice(&14u32.to_be_bytes());
            Ok(resp)
        }
    }

    fn nv_readpublic(idx: u32) -> Vec<u8> {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READPUBLIC.to_be_bytes());
        cmd.extend_from_slice(&idx.to_be_bytes());
        cmd
    }

    fn nv_read(idx: u32, size: u16, off: u16) -> Vec<u8> {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&22u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READ.to_be_bytes());
        cmd.extend_from_slice(&0x4000_0001u32.to_be_bytes());
        cmd.extend_from_slice(&idx.to_be_bytes());
        cmd.extend_from_slice(&size.to_be_bytes());
        cmd.extend_from_slice(&off.to_be_bytes());
        cmd
    }

    fn pcr_extend(pcr: u32) -> Vec<u8> {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_PCR_EXTEND.to_be_bytes());
        cmd.extend_from_slice(&pcr.to_be_bytes());
        cmd
    }

    fn pcr_read() -> Vec<u8> {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&17u32.to_be_bytes());
        cmd.extend_from_slice(&CC_PCR_READ.to_be_bytes());
        cmd.extend_from_slice(&[0, 0, 0, 1, 0x00, 0x0B, 0x03, 0x02, 0x00, 0x00]);
        cmd
    }

    #[test]
    fn nv_readpublic_on_ek_index_is_served_from_cert() {
        let mut router = Router {
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: None,
            mode: Mode::Relay,
            ek_cert: Some(vec![0x99; 128]),
            persistent_ek: None,
        };
        let resp = router.route(&nv_readpublic(0x01C0_0002)).unwrap();
        assert_eq!(resp_code(&resp), 0);
        let pub_len = u16::from_be_bytes([resp[10], resp[11]]) as usize;
        assert_eq!(pub_len, 14);
    }

    #[test]
    fn nv_read_on_ek_index_is_served_from_cert() {
        let mut router = Router {
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: None,
            mode: Mode::Relay,
            ek_cert: Some(vec![0x99; 128]),
            persistent_ek: None,
        };
        let resp = router.route(&nv_read(0x01C0_0002, 64, 0)).unwrap();
        assert_eq!(resp[12..12 + 64], vec![0x99; 64][..]);
    }

    #[test]
    fn nv_read_on_other_index_reaches_swtpm() {
        let mut router = Router {
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: None,
            mode: Mode::Relay,
            ek_cert: Some(vec![0x99; 128]),
            persistent_ek: None,
        };
        let resp = router.route(&nv_read(0x0150_0001, 32, 0)).unwrap();
        assert_eq!(resp[10], 0xAA);
    }

    #[test]
    fn pcr7_extend_is_answered_without_forwarding() {
        let mut router = Router {
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: None,
            mode: Mode::Relay,
            ek_cert: None,
            persistent_ek: None,
        };
        let resp = router.route(&pcr_extend(7)).unwrap();
        assert_eq!(resp_code(&resp), 0);
        assert_eq!(resp.len(), 10);
    }

    #[test]
    fn other_pcr_extend_reaches_swtpm() {
        let mut router = Router {
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: None,
            mode: Mode::Relay,
            ek_cert: None,
            persistent_ek: None,
        };
        let resp = router.route(&pcr_extend(3)).unwrap();
        assert_eq!(resp[10], 0xAA);
    }

    #[test]
    fn pcr_read_reaches_swtpm() {
        let mut router = Router {
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: None,
            mode: Mode::Relay,
            ek_cert: None,
            persistent_ek: None,
        };
        let resp = router.route(&pcr_read()).unwrap();
        assert_eq!(resp[10], 0xAA);
    }

    #[test]
    fn unparseable_command_falls_through_to_swtpm() {
        let mut router = Router {
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: None,
            mode: Mode::Relay,
            ek_cert: None,
            persistent_ek: None,
        };
        let resp = router.route(&[0u8; 4]).unwrap();
        assert_eq!(resp[10], 0xAA);
    }

    #[test]
    fn missing_swtpm_is_an_error() {
        let mut router = Router {
            swtpm: None,
            host: None,
            mode: Mode::Relay,
            ek_cert: None,
            persistent_ek: None,
        };
        assert!(router.route(&pcr_read()).is_err());
    }

    /// What an [EchoHost] was asked to do.
    struct Records {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        forgotten: Arc<Mutex<Vec<u32>>>,
    }

    /// A host backend that records what it was given.
    struct EchoHost {
        records: Records,
        fail: bool,
    }

    impl EchoHost {
        fn new() -> (Self, Records) {
            let records = Records {
                sent: Arc::new(Mutex::new(Vec::new())),
                forgotten: Arc::new(Mutex::new(Vec::new())),
            };
            let host = Self {
                records: Records {
                    sent: Arc::clone(&records.sent),
                    forgotten: Arc::clone(&records.forgotten),
                },
                fail: false,
            };
            (host, records)
        }

        fn reply(marker: u8) -> Vec<u8> {
            let mut resp = vec![0x80, 0x01, 0, 0, 0, 14, 0, 0, 0, 0, marker, 0, 0, 0];
            resp[2..6].copy_from_slice(&14u32.to_be_bytes());
            resp
        }
    }

    impl crate::backend::HostDevice for EchoHost {
        fn roundtrip(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
            self.records.sent.lock().unwrap().push(cmd.to_vec());
            if self.fail {
                return Err(crate::error::Error::NoHostTpm);
            }
            Ok(Self::reply(0xBB))
        }

        fn start_auth_session(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
            self.records.sent.lock().unwrap().push(cmd.to_vec());
            Ok(Self::reply(0x5E))
        }

        fn forget_session(&mut self, handle: u32) {
            self.records.forgotten.lock().unwrap().push(handle);
        }
    }

    fn start_auth_session() -> Vec<u8> {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_START_AUTH_SESSION.to_be_bytes());
        cmd
    }

    fn flush_context(handle: u32) -> Vec<u8> {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_FLUSH_CONTEXT.to_be_bytes());
        cmd.extend_from_slice(&handle.to_be_bytes());
        cmd
    }

    fn activate_credential() -> Vec<u8> {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_ACTIVATECREDENTIAL.to_be_bytes());
        cmd
    }

    fn host_only_router(host: EchoHost) -> Router {
        Router {
            mode: Mode::HostOnly,
            swtpm: None,
            host: Some(Box::new(host)),
            ek_cert: None,
            persistent_ek: None,
        }
    }

    #[test]
    fn host_only_sends_plain_commands_to_the_host() {
        let (host, rec) = EchoHost::new();
        let mut router = host_only_router(host);
        let resp = router.route(&pcr_read()).unwrap();
        assert_eq!(resp[10], 0xBB);
        assert_eq!(rec.sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn host_only_pins_pcr7_without_touching_the_host() {
        let (host, rec) = EchoHost::new();
        let mut router = host_only_router(host);
        let resp = router.route(&pcr_extend(7)).unwrap();
        assert_eq!(resp_code(&resp), 0);
        assert!(rec.sent.lock().unwrap().is_empty());
    }

    #[test]
    fn host_only_delegates_start_auth_session() {
        let (host, _rec) = EchoHost::new();
        let mut router = host_only_router(host);
        let resp = router.route(&start_auth_session()).unwrap();
        assert_eq!(resp[10], 0x5E);
    }

    #[test]
    fn host_only_reports_forgotten_handles() {
        let (host, rec) = EchoHost::new();
        let mut router = host_only_router(host);
        router.route(&flush_context(0x0300_0001)).unwrap();
        assert_eq!(*rec.forgotten.lock().unwrap(), vec![0x0300_0001]);
    }

    #[test]
    fn host_only_without_host_is_an_error() {
        let mut router = Router {
            mode: Mode::HostOnly,
            swtpm: None,
            host: None,
            ek_cert: None,
            persistent_ek: None,
        };
        assert!(router.route(&pcr_read()).is_err());
    }

    #[test]
    fn relay_start_auth_session_reaches_swtpm() {
        let (host, rec) = EchoHost::new();
        let mut router = Router {
            mode: Mode::Relay,
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: Some(Box::new(host)),
            ek_cert: None,
            persistent_ek: None,
        };
        let resp = router.route(&start_auth_session()).unwrap();
        assert_eq!(resp[10], 0xAA);
        assert!(rec.sent.lock().unwrap().is_empty());
    }

    #[test]
    fn relay_credential_command_reaches_the_host() {
        let (host, rec) = EchoHost::new();
        let mut router = Router {
            mode: Mode::Relay,
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: Some(Box::new(host)),
            ek_cert: None,
            persistent_ek: None,
        };
        let resp = router.route(&activate_credential()).unwrap();
        assert_eq!(resp[10], 0xBB);
        assert_eq!(rec.sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn relay_host_failure_falls_through_to_swtpm() {
        let (mut host, _rec) = EchoHost::new();
        host.fail = true;
        let mut router = Router {
            mode: Mode::Relay,
            swtpm: Some(Box::new(Echo {
                sent: vec![],
                marker: 0xAA,
            })),
            host: Some(Box::new(host)),
            ek_cert: None,
            persistent_ek: None,
        };
        let resp = router.route(&activate_credential()).unwrap();
        assert_eq!(resp[10], 0xAA);
    }
}
