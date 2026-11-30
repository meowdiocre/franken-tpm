//! Thin CLI adapter: parse args, build the router, serve.

use std::process::ExitCode;

use clap::Parser as _;
use franken_tpm::args::Args;
use franken_tpm::backend::{HostDevice, HostTpm};
use franken_tpm::router::{Mode, Router};
use franken_tpm::serve::serve;

fn main() -> ExitCode {
    // Parse first so --help/--version do not build a logger.
    let args = match Args::try_parse() {
        Ok(a) => a,
        // clap renders help/version/usage and exits with its own code.
        Err(e) => e.exit(),
    };
    let level = if args.verbose { "debug" } else { "info" };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level))
        .format_timestamp(None)
        .init();

    // A host TPM that will not open is not fatal: the proxy still serves
    // the EK certificate and relays to swtpm.
    let (host, persistent_ek) = match &args.host_tpm {
        Some(path) => match HostTpm::open(path) {
            Ok((host, ek)) => (Some(host), ek),
            Err(e) => {
                log::error!("cannot open {}: {e}", path.display());
                (None, None)
            }
        },
        None => (None, None),
    };

    let ek_cert = args.ek_cert.as_ref().map(|p| {
        match std::fs::read(p) {
            Ok(v) => v,
            Err(e) => {
                log::error!("cannot read {}: {e}", p.display());
                std::process::exit(2);
            }
        }
    });

    let router = Router {
        mode: if args.host_only {
            Mode::HostOnly
        } else {
            Mode::Relay
        },
        swtpm: None,
        host: host.map(|h| Box::new(h) as Box<dyn HostDevice + Send>),
        ek_cert,
        persistent_ek,
    };

    serve(&args, router)
}
