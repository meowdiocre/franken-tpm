//! Command-line surface. The flags are the contract with
//! `scripts/swtpm-wrap.sh` and `scripts/tpm-host-wrap.sh`.

use std::path::PathBuf;

use clap::Parser;

/// Split-routing TPM 2.0 proxy between QEMU and swtpm.
///
/// QEMU connects to `--listen`; swtpm's control socket is `--upstream`. With
/// `--host-only` there is no swtpm: every TPM command goes to `--host-tpm`.
#[derive(Debug, Parser)]
#[command(version, about, disable_help_subcommand = true)]
pub struct Args {
    /// Socket path QEMU connects to
    #[arg(long)]
    pub listen: PathBuf,

    /// swtpm control socket the proxy relays to
    #[arg(long, conflicts_with = "host_only")]
    pub upstream: Option<PathBuf>,

    /// Host TPM device, e.g. /dev/tpmrm0
    #[arg(long)]
    pub host_tpm: Option<PathBuf>,

    /// DER file served for NV_Read/NV_ReadPublic on the EK indices
    #[arg(long)]
    pub ek_cert: Option<PathBuf>,

    /// Forward every command to the host TPM instead of swtpm
    #[arg(long)]
    pub host_only: bool,

    /// Verbose log (same as RUST_LOG=debug)
    #[arg(long)]
    pub verbose: bool,
}
