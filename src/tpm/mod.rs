//! TPM 2.0 framing, vocabulary, and response synthesis.
//!
//! Nothing here opens a socket or a file. Every function takes bytes and
//! returns bytes, so the router and the synthesizers test without hardware.

mod frame;
mod synth;
mod vocab;

pub use frame::{parse_header, read_cmd, read_public_cmd, resp_code, Header, FRAME_MAX, FRAME_MIN};
pub use synth::{
    flush_context_cmd, is_ek_create_primary, name_of, nv_public, extends_pcr7, pcr_extend_ok,
    read_public_handle, synth_create_primary, synth_nv, synth_read_public,
};
pub use vocab::{
    ctrl_req_len, is_ek_cert_index, is_host_forwarded, is_pcr_command, nv_index, CC_ACTIVATECREDENTIAL,
    CC_CREATEPRIMARY, CC_FLUSH_CONTEXT, CC_GETCAPABILITY, CC_MAKECREDENTIAL, CC_NV_DEFINESPACE,
    CC_NV_READ, CC_NV_READPUBLIC, CC_NV_WRITE, CC_PCR_EVENT, CC_PCR_EXTEND, CC_PCR_READ,
    CC_PCR_RESET, CC_QUOTE, CC_READPUBLIC, CC_SIGN, CC_START_AUTH_SESSION, EK_PERSISTENT,
    CMD_GET_CAPABILITY, CMD_GET_CONFIG, CMD_GET_TPMESTABLISHED, CMD_LOCK_STORAGE,
    CMD_SET_BUFFERSIZE, CMD_SET_DATAFD,
};
