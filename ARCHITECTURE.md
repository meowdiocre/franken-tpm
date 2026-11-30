# franken-tpm architecture

Rough outline of the modules and how they fit together, top down.

## `src/main.rs` and `src/args.rs`

The CLI adapter. `main.rs` parses arguments (clap), opens the host TPM if
`--host-tpm` was given, reads `--ek-cert`, builds the `Router`, and hands
both to `serve()`. Nothing else lives here. `args.rs` is the flag surface,
the contract with the wrapper scripts that start it.

A host TPM that will not open is not fatal: the proxy logs the error and
keeps serving the certificate and relaying to swtpm. `--verbose` maps to
`RUST_LOG=debug`, and `RUST_LOG` works for finer control.

## `src/serve.rs`

Binds the listen socket, chmods it 0666 (QEMU runs as a different user than
the backend), and accepts connections forever, one thread per QEMU. It picks
the control loop: relay mode with an upstream, or `--host-only` without.

## `src/control/`

Speaks swtpm's control protocol. Nothing else knows it exists.

- `protocol.rs`: `sendmsg`/`recvmsg` with one SCM_RIGHTS fd, via `nix`.
  The only `unsafe` in the crate is taking ownership of a received fd, with
  a SAFETY comment next to it.
- `relay.rs`: the two control loops and the one data pump. `control_loop`
  relays the control channel to swtpm byte for byte, except `CMD_SET_DATAFD`:
  QEMU hands the data socket over as an fd, the proxy swaps in its own
  socketpair end, installs the proxy's end as the router's swtpm backend, and
  spawns the pump on QEMU's end. `control_loop_host` answers the control
  commands itself and spawns the pump directly; there is no swtpm behind it.

One `pump` serves both modes. It reads a TPM command, locks the router,
routes, writes the response back. The mode is `Router::mode`: `Mode::Relay`
with an swtpm behind the proxy, `Mode::HostOnly` without.

## `src/router.rs`

Decides who answers each TPM command. The routing table is in the module
docs. It owns two backend slots, `swtpm` and `host`, plus the EK certificate
and the persistent EK public. The PCR 7 pin (extend answered locally, never
forwarded) and the session-recycling handoff live here.

The synthesis steps are the same in both modes; only the fallback differs.
`Mode::HostOnly` sends every unsynthesized command to the host TPM, with
`StartAuthSession` going through the session recycler and `FlushContext`
updating the tracker. `Mode::Relay` sends everything to swtpm except
`ActivateCredential`/`MakeCredential`, which need the hardware EK and fall
back to swtpm if the host device errors.

The router takes and returns byte vectors and calls backends through the
`TpmChannel` and `HostDevice` traits, so every routing decision is
unit-testable with an in-memory backend.

## `src/backend/`

The two TPM implementations.

- `swtpm.rs`: a connected data socket, one command per round trip.
- `host.rs`: `/dev/tpmrm0`, opened once for the process lifetime. The device
  flushes transient objects when its fd closes, so reopening per command
  would destroy the AK between Create and ActivateCredential.
  `SessionTracker` remembers handed-out session handles, oldest first. When
  the fTPM refuses a new session for lack of memory (it cannot save session
  contexts, vendor code 0x1DA), the oldest remembered handle is flushed and
  the command retried.

`TpmChannel` is the seam for swtpm: `roundtrip(cmd) -> Result<Vec<u8>>`.
`HostDevice` adds the session bookkeeping the device needs.

## `src/tpm/`

Pure TPM 2.0 bytes. No sockets, no files, no clocks.

- `frame.rs`: the 10-byte header, one-command reads, response codes.
- `vocab.rs`: the command and control code tables, the NV-index and
  command-class predicates.
- `synth.rs`: the responses the proxy writes itself, the EK certificate NV
  indices from `--ek-cert`, the persistent EK public for CreatePrimary and
  ReadPublic, the PCR 7 success reply, FlushContext.

The synthesizers are the most subtle code in the crate. Each carries the
comment explaining which verifier it exists for.

## `src/error.rs`

One `thiserror` enum for the whole crate, and a `Result` alias defaulting to
it. The control and backend layers convert `io::Error` through `#[from]`.

## Tests

Three layers:

1. `#[cfg(test)]` unit tests, colocated with each module. The router tests
   use `Echo` and `EchoHost` backends that record what they were given; the
   synth tests build commands by hand and assert on the response layouts; the
   protocol tests pass a real fd across a socketpair.
2. `test/proxytest.py`: mock swtpm, mock QEMU, four assertions on the routing
   decisions. No QEMU, no real swtpm, no host TPM. Run it against
   `target/release/franken-tpm`.
3. `test/realtest.py`: real swtpm (`SWTPM_REAL`, default
   `/usr/bin/swtpm.real`, because `/usr/bin/swtpm` may be the vmw wrapper
   script), real `/dev/tpmrm0`, real AMD EK certificate. Needs root for the
   TPM device.

```console
$ cargo test                       # unit suite
$ cargo build --release
$ python3 test/proxytest.py        # routing over a mock swtpm
$ sudo python3 test/realtest.py --ek-cert /opt/vmw/franken-tpm/amd-ek.der
```

`ek_matches_amd_cert` compares the host fTPM's EK against the certificate on
disk. If the fTPM was reprovisioned, the certificate is stale and the check
fails; re-run `fetch-amd-ek.py` to refresh it.
