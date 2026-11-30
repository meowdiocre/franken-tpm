# franken-tpm

A split-routing TPM 2.0 proxy that sits between QEMU and swtpm.

## Wiring

libvirt gives QEMU one control socket and swtpm owns it:

```
-chardev socket,id=chrtpm,path=/run/libvirt/qemu/swtpm/12-aptwannabe-swtpm.sock
-tpmdev emulator,id=tpm-tpm0,chardev=chrtpm
```

swtpm listens on that path with `--ctrl type=unixio,path=...`.

To insert the proxy, move swtpm to a private path and point QEMU at the proxy:

```bash
# swtpm now listens somewhere QEMU never sees
swtpm socket --ctrl type=unixio,path=/run/libvirt/qemu/swtpm/aptwannabe-upstream.sock,mode=0600 \
  --tpmstate dir=/var/lib/libvirt/swtpm/<uuid>/tpm2,mode=0600,lock --tpm2

# proxy owns the socket QEMU was given
franken-tpm \
  --listen   /run/libvirt/qemu/swtpm/12-aptwannabe-swtpm.sock \
  --upstream /run/libvirt/qemu/swtpm/aptwannabe-upstream.sock \
  --host-tpm /dev/tpmrm0 \
  --ek-cert  /etc/franken-tpm/ek-cert.der
```

libvirt regenerates the swtpm command line, so in practice the proxy is started
by a `qemu` hook or a systemd unit that owns both sockets. The QEMU arguments
do not change.

## How the data channel is captured

QEMU does not connect a second socket. It creates a `socketpair`, keeps one
end, and passes the other to swtpm as `SCM_RIGHTS` on the control channel
inside `CMD_SET_DATAFD` (`tpm_emulator_prepare_data_fd` in
`backends/tpm/tpm_emulator.c`).

The proxy therefore receives that fd, creates its own `socketpair`, sends one
end to swtpm in a rewritten `CMD_SET_DATAFD`, and pumps TPM commands between
the two. Without this step there is nothing to intercept, because QEMU and
swtpm would talk directly.

## Routing

The proxy has two modes. The synthesis steps are the same; only the
fallback differs.

- `--host-only`: the host TPM answers every command that is not
  synthesized. The guest shares the host TPM's PCR banks.
- relay mode (`--upstream`): swtpm answers, except `ActivateCredential`
  and `MakeCredential`, which use the host TPM when one is configured and
  fall back to swtpm on error.

| Command | Host-only | Relay |
|---|---|---|
| `NV_ReadPublic`, `NV_Read` on the EK certificate indices | `--ek-cert` | `--ek-cert` |
| EK `CreatePrimary`, `ReadPublic` of `0x81010001` | synthesized | synthesized |
| `PCR_Extend` on PCR 7 | pinned | pinned |
| other `PCR_*` | host TPM | swtpm |
| `ActivateCredential`, `MakeCredential` | host TPM | host TPM, then swtpm |
| everything else | host TPM | swtpm |

In host-only mode the guest's PCRs are the host's PCRs. A TCG log to
hardware PCR comparison (`tpmtool comparepcr`) therefore mismatches.

## Build and test

```bash
cargo build --release
cargo test                    # unit tests, no hardware needed
python3 test/proxytest.py    # mock swtpm + mock QEMU, four assertions

# real swtpm + real /dev/tpmrm0 + real AMD EK certificate; needs root
sudo python3 test/realtest.py --ek-cert /etc/franken-tpm/ek-cert.der
```

`test/realtest.py` uses `SWTPM_REAL` (default `/usr/bin/swtpm.real`)
because `/usr/bin/swtpm` may be the vmw wrapper script. See
[ARCHITECTURE.md](ARCHITECTURE.md) for the module layout and the layering.

## Verification

![swtpm-dtc v3.1, v4.0, v5.0, and v5.2 results](assets/swtpm-dtc.png)

NotRequiem's swtpm-dtc v3.1, v4.0, v5.0, and v5.2 against the guest TPM.
v5.2 accepts the AMD chain (`id:00030001` -> `PRG-RN` -> `AMDTPM`) once
`AMDTPM` is in the guest ROOT store and returns `TPM is legit.` The older
versions only trust Microsoft's `TrustedTpm.cab`, which does not include
`AMDTPM`, so they return `TPM is NOT trusted (EK failed Microsoft PKI
validation).`

v5.2 full output:

![swtpm-dtc v5.2 full output](assets/swtpm-dtc-v5.2.png)

The routing follows the TPM 2.0 Library and the QEMU/swtpm interfaces:

- `NV_ReadPublic` "is used to read the public area and Name of an NV Index"
  and "no authorization is required" (Part 3, 31.6.1). The proxy serves the
  EK certificate indices from `--ek-cert`.
- The Name of an NV index is `nameAlg || HnameAlg(handle -> nvPublicArea)`
  (Part 1, Table 6). The proxy emits `0x000b || SHA-256(publicArea)`.
- `CreatePrimary` "will create and load a Primary Object" and "the sensitive
  area is not returned" (Part 3, 24.1.1).
- QEMU sends the data socket to swtpm as `SCM_RIGHTS` in `CMD_SET_DATAFD`
  (QEMU 11.0.3, `backends/tpm/tpm_emulator.c`); swtpm(8) gives the TPM a
  separate control channel.

Sources: [TPM 2.0 Part 1][p1], [Part 3][p3], [QEMU 11.0.3][qemu], [swtpm(8)][swtpm].

[p1]: https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-1-Version-184_pub.pdf
[p3]: https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-3-Version-184_pub.pdf
[qemu]: https://gitlab.com/qemu-project/qemu/-/blob/v11.0.3/backends/tpm/tpm_emulator.c
[swtpm]: https://manpages.debian.org/swtpm.8
