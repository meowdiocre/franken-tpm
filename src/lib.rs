//! Split-routing TPM 2.0 proxy between QEMU and swtpm.
//!
//! QEMU connects to the control socket. The proxy relays every control
//! message to swtpm, except `CMD_SET_DATAFD`, which carries the data-channel
//! socket as SCM_RIGHTS: the proxy swaps in its own socketpair end, so TPM
//! commands pass through the [router].
//!
//! Layers, top down:
//!
//! `control`: speaks swtpm's control protocol and hands the router a data
//! stream. `router`: decides who answers each TPM command. `backend`: the two
//! TPM implementations, swtpm and the host device. `tpm`: framing and
//! response synthesis, no sockets.
//!
//! See `docs/tpm/attestation.md` in the vmw repository for why a hardware
//! quote cannot cover guest PCRs.

pub mod args;
pub mod backend;
pub mod control;
pub mod error;
pub mod router;
pub mod serve;
pub mod tpm;
