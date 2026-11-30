//! Listener and accept loop: one thread per QEMU connection.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::exit;
use std::sync::{Arc, Mutex};

use crate::args::Args;
use crate::control::{control_loop, control_loop_host};
use crate::router::Router;

/// Bind the listen socket and serve connections forever.
///
/// QEMU runs as a different user than the backend, so the socket must be
/// connectable by anyone: connecting needs write permission on it.
pub fn serve(args: &Args, router: Router) -> ! {
    let router = Arc::new(Mutex::new(router));

    let _ = fs::remove_file(&args.listen);
    let listener = match UnixListener::bind(&args.listen) {
        Ok(l) => l,
        Err(e) => {
            log::error!("bind {}: {e}", args.listen.display());
            exit(1);
        }
    };
    if let Err(e) = fs::set_permissions(&args.listen, fs::Permissions::from_mode(0o666)) {
        log::warn!("chmod {}: {e}", args.listen.display());
    }

    let upstream = args
        .upstream
        .as_deref()
        .map(Path::display)
        .map(|d| d.to_string())
        .unwrap_or_default();
    let target = if args.host_only {
        "host TPM".to_string()
    } else {
        upstream.clone()
    };
    log::info!(
        "franken-tpm listening on {} -> {}",
        args.listen.display(),
        target
    );

    for conn in listener.incoming() {
        match conn {
            Ok(qemu) => {
                let router = Arc::clone(&router);
                if args.host_only {
                    std::thread::spawn(move || control_loop_host(qemu, router));
                } else {
                    let up = upstream.clone();
                    std::thread::spawn(move || control_loop(qemu, &up, router));
                }
            }
            Err(e) => log::error!("accept: {e}"),
        }
    }
    exit(0)
}
