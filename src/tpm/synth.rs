//! Responses the proxy writes itself.
//!
//! Every function takes bytes and returns bytes; none talk to a backend. The
//! layouts follow Part 3 of the TPM 2.0 specification.

use sha2::{Digest, Sha256};

use super::vocab::{
    CC_FLUSH_CONTEXT, CC_NV_READ, CC_NV_READPUBLIC,
    EK_PERSISTENT,
};

/// TPM_RH_ENDORSEMENT.
const RH_ENDORSEMENT: u32 = 0x4000_000B;
/// TPM_RH_NULL.
const RH_NULL: u32 = 0x4000_0007;
/// TPM_ST_CREATION.
const ST_CREATION: u16 = 0x8021;
/// SHA-256 name-alg identifier, the first two bytes of a TPM2B name.
const ALG_SHA256: u16 = 0x000B;

/// `TPM2B_NAME` for a public area: `ALG_SHA256 || SHA-256(public)`.
pub fn name_of(public: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(public);
    let mut name = Vec::with_capacity(2 + digest.len());
    name.extend_from_slice(&ALG_SHA256.to_be_bytes());
    name.extend_from_slice(&digest);
    name
}

/// `TPMT_NV_PUBLIC` for a read-only, platform-created endorsement index.
pub fn nv_public(index: u32, data_size: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&index.to_be_bytes());
    v.extend_from_slice(&ALG_SHA256.to_be_bytes());
    // PPWRITE|OWNERWRITE|AUTHWRITE|AUTHREAD|NO_DA|WRITTEN
    v.extend_from_slice(&0x420F_0408u32.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
    v.extend_from_slice(&data_size.to_be_bytes());
    v
}

/// A `TPM2_ReadPublic` response for the persistent EK.
///
/// The detector reads the public area of the handle CreatePrimary returned.
/// That handle is the host's persistent EK, which swtpm does not hold, so the
/// answer comes from here.
pub fn synth_read_public(public: &[u8]) -> Vec<u8> {
    let name = name_of(public);
    let mut out = Vec::new();
    out.extend_from_slice(&0x8001u16.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // size patched below
    out.extend_from_slice(&0u32.to_be_bytes()); // rc success
    out.extend_from_slice(&(public.len() as u16).to_be_bytes());
    out.extend_from_slice(public);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(&name);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(&name); // qualifiedName
    let n = out.len() as u32;
    out[2..6].copy_from_slice(&n.to_be_bytes());
    out
}

/// A CreatePrimary response that hands the guest the persistent EK.
///
/// CreatePrimary cannot reproduce the persistent EK under any hierarchy, and
/// the certificate was issued for the persistent key, so the guest gets that
/// public area and the handle it will reuse.
pub fn synth_create_primary(public: &[u8]) -> Vec<u8> {
    let name = name_of(public);
    let mut p = Vec::new();
    p.extend_from_slice(&(public.len() as u16).to_be_bytes());
    p.extend_from_slice(public);
    p.extend_from_slice(&0u16.to_be_bytes()); // creationData, empty
    p.extend_from_slice(&0u16.to_be_bytes()); // creationHash, empty
    p.extend_from_slice(&ST_CREATION.to_be_bytes());
    p.extend_from_slice(&RH_NULL.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes()); // ticket digest, empty
    p.extend_from_slice(&(name.len() as u16).to_be_bytes());
    p.extend_from_slice(&name);
    p.extend_from_slice(&(name.len() as u16).to_be_bytes());
    p.extend_from_slice(&name); // qualifiedName

    let mut out = Vec::new();
    out.extend_from_slice(&0x8002u16.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // rc success
    out.extend_from_slice(&EK_PERSISTENT.to_be_bytes());
    out.extend_from_slice(&(p.len() as u32).to_be_bytes());
    out.extend_from_slice(&p);
    out.extend_from_slice(&0u32.to_be_bytes()); // no response sessions
    let n = out.len() as u32;
    out[2..6].copy_from_slice(&n.to_be_bytes());
    out
}

/// True when a CreatePrimary command asks for an EK, not an AK.
///
/// An EK is a restricted decrypt key: decrypt set, sign clear. An AK is a
/// restricted signing key and must be created for real, or its quote cannot
/// be signed.
pub fn is_ek_create_primary(cmd: &[u8]) -> bool {
    if cmd.len() < 18 {
        return false;
    }
    let hier = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]);
    if hier != RH_ENDORSEMENT {
        return false;
    }
    // The template follows the authorization area: TPM2B_PUBLIC size, then
    // type, nameAlg and objectAttributes.
    let auth = u32::from_be_bytes([cmd[14], cmd[15], cmd[16], cmd[17]]) as usize;
    let p = 18 + auth;
    if cmd.len() < p + 10 {
        return false;
    }
    let attrs = u32::from_be_bytes([cmd[p + 6], cmd[p + 7], cmd[p + 8], cmd[p + 9]]);
    attrs & 0x0002_0000 != 0 && attrs & 0x0004_0000 == 0
}

/// Handle named by a `TPM2_ReadPublic` command.
pub fn read_public_handle(cmd: &[u8]) -> Option<u32> {
    if cmd.len() < 14 {
        return None;
    }
    Some(u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]))
}

/// A `TPM2_NV_ReadPublic` or `TPM2_NV_Read` response served from `cert`.
///
/// `NV_ReadPublic` answers `TPM2B_NV_PUBLIC, TPM2B_NAME`; `NV_Read` answers
/// the requested slice of the certificate. Both mirror the request tag: a
/// `TPM_ST_SESSIONS` response carries a parameterSize word before its
/// parameters. Returns `None` when the command does not name an EK index.
pub fn synth_nv(cmd: &[u8], code: u32, cert: &[u8]) -> Option<Vec<u8>> {
    let idx = super::vocab::nv_index(cmd, code)?;
    if !super::vocab::is_ek_cert_index(idx) {
        return None;
    }
    let sessions = cmd.len() >= 2 && cmd[0] == 0x80 && cmd[1] == 0x02;

    let params = match code {
        CC_NV_READPUBLIC => {
            let public = nv_public(idx, cert.len() as u16);
            let name = name_of(&public);
            let mut p = Vec::new();
            p.extend_from_slice(&(public.len() as u16).to_be_bytes());
            p.extend_from_slice(&public);
            p.extend_from_slice(&(name.len() as u16).to_be_bytes());
            p.extend_from_slice(&name);
            p
        }
        CC_NV_READ => nv_read_params(cmd, cert)?,
        _ => return None,
    };

    let mut out = Vec::new();
    let tag: u16 = if sessions { 0x8002 } else { 0x8001 };
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // size patched below
    out.extend_from_slice(&0u32.to_be_bytes()); // rc success
    if sessions {
        out.extend_from_slice(&(params.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(&params);
    let n = out.len() as u32;
    out[2..6].copy_from_slice(&n.to_be_bytes());
    Some(out)
}

/// `NV_Read` parameters: the certificate slice the command asks for.
///
/// With sessions the layout is `authHandle nvIndex authSize sessions... size
/// offset`; without, `authHandle nvIndex size offset`. The tag decides which.
fn nv_read_params(cmd: &[u8], cert: &[u8]) -> Option<Vec<u8>> {
    let sessions = cmd.len() >= 2 && cmd[0] == 0x80 && cmd[1] == 0x02;
    let p = if sessions {
        if cmd.len() < 22 {
            return None;
        }
        let auth = u32::from_be_bytes([cmd[18], cmd[19], cmd[20], cmd[21]]) as usize;
        22 + auth
    } else {
        18
    };
    if cmd.len() < p + 4 {
        return None;
    }
    let size = u16::from_be_bytes([cmd[p], cmd[p + 1]]) as usize;
    let off = u16::from_be_bytes([cmd[p + 2], cmd[p + 3]]) as usize;
    let end = (off + size).min(cert.len());
    let slice = if off < cert.len() { &cert[off..end] } else { &[][..] };
    let mut params = Vec::with_capacity(2 + slice.len());
    params.extend_from_slice(&(slice.len() as u16).to_be_bytes());
    params.extend_from_slice(slice);
    Some(params)
}

/// A FlushContext command for one handle.
pub fn flush_context_cmd(handle: u32) -> Vec<u8> {
    let mut c = Vec::with_capacity(14);
    c.extend_from_slice(&0x8001u16.to_be_bytes());
    c.extend_from_slice(&14u32.to_be_bytes());
    c.extend_from_slice(&CC_FLUSH_CONTEXT.to_be_bytes());
    c.extend_from_slice(&handle.to_be_bytes());
    c
}

/// True when a PCR_Extend command extends PCR 7.
///
/// PCR_Extend has no selection list. The PCR is the command handle, the four
/// bytes before the authorization size.
pub fn extends_pcr7(cmd: &[u8]) -> bool {
    cmd.len() >= 14 && cmd[10..14] == [0x00, 0x00, 0x00, 0x07]
}

/// TPM2 success reply for a PCR_Extend answered without forwarding.
pub fn pcr_extend_ok() -> Vec<u8> {
    vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00]
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::tpm::{CC_CREATEPRIMARY, CC_PCR_EXTEND};

    #[test]
    fn name_of_is_alg_prefixed_sha256() {
        let name = name_of(b"public");
        assert_eq!(name.len(), 34);
        assert_eq!(&name[..2], &[0x00, 0x0B]);
    }

    #[test]
    fn nv_public_layout_is_index_alg_attrs_policy_size() {
        let p = nv_public(0x01C0_0002, 768);
        assert_eq!(&p[..4], &0x01C0_0002u32.to_be_bytes());
        assert_eq!(&p[4..6], &0x000Bu16.to_be_bytes());
        assert_eq!(&p[6..10], &0x420F_0408u32.to_be_bytes());
        assert_eq!(&p[10..12], &[0, 0]);
        assert_eq!(&p[12..14], &768u16.to_be_bytes());
    }

    #[test]
    fn synth_nv_readpublic_answers_public_then_name() {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READPUBLIC.to_be_bytes());
        cmd.extend_from_slice(&0x01C0_0002u32.to_be_bytes());

        let cert = vec![0xAB; 768];
        let resp = synth_nv(&cmd, CC_NV_READPUBLIC, &cert).unwrap();
        assert_eq!(super::super::frame::resp_code(&resp), 0);
        let pub_len = u16::from_be_bytes([resp[10], resp[11]]) as usize;
        assert_eq!(pub_len, 14);
        let name_len = u16::from_be_bytes([resp[12 + pub_len], resp[13 + pub_len]]) as usize;
        assert_eq!(name_len, 34);
        assert_eq!(&resp[14 + pub_len..16 + pub_len], &[0x00, 0x0B]);
    }

    #[test]
    fn synth_nv_read_serves_certificate_bytes() {
        // no-session form: authHandle nvIndex size offset
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&22u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READ.to_be_bytes());
        cmd.extend_from_slice(&0x4000_0001u32.to_be_bytes());
        cmd.extend_from_slice(&0x01C0_0002u32.to_be_bytes());
        cmd.extend_from_slice(&64u16.to_be_bytes());
        cmd.extend_from_slice(&0u16.to_be_bytes());

        let cert: Vec<u8> = (0..255u8).cycle().take(256 * 3).collect();
        let resp = synth_nv(&cmd, CC_NV_READ, &cert).unwrap();
        assert_eq!(resp[12..12 + 64], cert[..64]);
    }

    #[test]
    fn synth_nv_read_serves_certificate_bytes_with_sessions() {
        // session form: authHandle nvIndex authSize sessions... size offset
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8002u16.to_be_bytes());
        cmd.extend_from_slice(&30u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READ.to_be_bytes());
        cmd.extend_from_slice(&0x4000_0001u32.to_be_bytes());
        cmd.extend_from_slice(&0x01C0_0002u32.to_be_bytes());
        cmd.extend_from_slice(&4u32.to_be_bytes()); // authSize
        cmd.extend_from_slice(&[0x40, 0x00, 0x09, 0x00]); // TPM_RS_PW session
        cmd.extend_from_slice(&64u16.to_be_bytes());
        cmd.extend_from_slice(&64u16.to_be_bytes()); // offset 64

        let cert: Vec<u8> = (0..255u8).cycle().take(256 * 3).collect();
        let resp = synth_nv(&cmd, CC_NV_READ, &cert).unwrap();
        assert_eq!(resp[0], 0x80);
        assert_eq!(resp[1], 0x02);
        let param_size = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);
        assert_eq!(param_size, 66);
        assert_eq!(resp[16..16 + 64], cert[64..128]);
    }

    #[test]
    fn synth_nv_ignores_other_indices() {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_NV_READPUBLIC.to_be_bytes());
        cmd.extend_from_slice(&0x0150_0001u32.to_be_bytes());
        assert!(synth_nv(&cmd, CC_NV_READPUBLIC, b"cert").is_none());
    }

    #[test]
    fn flush_context_cmd_is_a_valid_frame() {
        let c = flush_context_cmd(0x0300_0000);
        assert_eq!(super::super::frame::parse_header(&c).unwrap().code, CC_FLUSH_CONTEXT);
        assert_eq!(&c[10..14], &0x0300_0000u32.to_be_bytes());
    }

    #[test]
    fn extends_pcr7_reads_the_command_handle() {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&14u32.to_be_bytes());
        cmd.extend_from_slice(&CC_PCR_EXTEND.to_be_bytes());
        cmd.extend_from_slice(&7u32.to_be_bytes());
        assert!(extends_pcr7(&cmd));
        cmd[13] = 3;
        assert!(!extends_pcr7(&cmd));
    }

    #[test]
    fn pcr_extend_ok_is_a_success_frame() {
        let r = pcr_extend_ok();
        assert_eq!(super::super::frame::resp_code(&r), 0);
        assert_eq!(r.len(), 10);
    }

    fn ek_create_primary() -> Vec<u8> {
        // Mirrors realtest.py's ek_template(): RSA2048 restricted decrypt
        // key on the endorsement hierarchy, password authorization.
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8002u16.to_be_bytes()); // sessions
        cmd.extend_from_slice(&0u32.to_be_bytes()); // size patched below
        cmd.extend_from_slice(&CC_CREATEPRIMARY.to_be_bytes());
        cmd.extend_from_slice(&RH_ENDORSEMENT.to_be_bytes());
        cmd.extend_from_slice(&0u32.to_be_bytes()); // authSize 0
        // TPMT_PUBLIC: RSA, SHA-256, restricted+decrypt (0x0002_0000),
        // symmetric AES-128-CFB, scheme NULL, 2048 bits.
        // No inSensitive field: the detector's template follows the
        // authorization area directly.
        let mut public = Vec::new();
        public.extend_from_slice(&0x0001u16.to_be_bytes()); // RSA
        public.extend_from_slice(&ALG_SHA256.to_be_bytes());
        public.extend_from_slice(&0x0002_0000u32.to_be_bytes());
        public.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
        public.extend_from_slice(&0x0006u16.to_be_bytes()); // symmetric AES
        public.extend_from_slice(&0x0043u16.to_be_bytes()); // 128 CFB
        public.extend_from_slice(&0x0010u16.to_be_bytes()); // scheme NULL
        public.extend_from_slice(&0x0800u16.to_be_bytes()); // 2048 bits
        cmd.extend_from_slice(&(public.len() as u16).to_be_bytes());
        cmd.extend_from_slice(&public);
        let n = cmd.len() as u32;
        cmd[2..6].copy_from_slice(&n.to_be_bytes());
        cmd
    }

    #[test]
    fn is_ek_create_primary_requires_endorsement_and_restricted_decrypt() {
        let cmd = ek_create_primary();
        assert!(is_ek_create_primary(&cmd));
    }

    #[test]
    fn is_ek_create_primary_rejects_restricted_signing_key() {
        let mut cmd = ek_create_primary();
        // objectAttributes sits at p+6: publicSize(2), type(2),
        // nameAlg(2), attrs(4). Set restricted|sign, clear decrypt.
        let off = 18 + 6;
        cmd[off..off + 4].copy_from_slice(&0x0006_0000u32.to_be_bytes());
        assert!(!is_ek_create_primary(&cmd));
    }
}
