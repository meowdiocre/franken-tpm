# Verification and references

## Detector

![swtpm-dtc v5.2 output](swtpm-dtc.png)

The capture is from the vmw lab harness, `scripts/tpm_verify.sh --trust-ca`.
It runs NotRequiem's swtpm-dtc v5.2 inside the guest and prints the trusted
root, the EK certificate chain, and the verdict: `TPM is legit.`

## References

The routing follows the TPM 2.0 Library specification and the interfaces of
the two implementations the proxy sits between.

### TPM 2.0, Part 3, 31.6.1

> This command is used to read the public area and Name of an NV Index. The
> public area of an Index is not privacy-sensitive, and no authorization is
> required to read this data.

The proxy answers `NV_ReadPublic` for the EK certificate indices from
`--ek-cert`. No host TPM call and no authorization are involved.

### TPM 2.0, Part 1, Table 6

> Name ∶= nameAlg ∥ HnameAlg (handle → nvPublicArea)

For those indices the name is `0x000b` followed by the SHA-256 of the
marshaled public area, which is what the proxy emits.

### TPM 2.0, Part 3, 24.1.1

> The command will create and load a Primary Object. The sensitive area is
> not returned.

The EK is created under the endorsement hierarchy and its public area is
served from the persistent handle. The private part stays in the host TPM.

### QEMU, `backends/tpm/tpm_emulator.c`

```c
qemu_socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
qemu_chr_fe_set_msgfds(&tpm_emu->ctrl_chr, fds + 1, 1);
if (tpm_emulator_ctrlcmd(tpm_emu, CMD_SET_DATAFD, &res, 0,
                         sizeof(ptm_res), sizeof(res)) < 0 || res != 0) {
```

QEMU keeps one end of the socketpair and sends the other to swtpm as
`SCM_RIGHTS` in `CMD_SET_DATAFD`. The proxy has to sit on the control channel
to receive that fd and install its own backend.

### swtpm(8)

> This option adds a control channel to the TPM. The control channel can
> either use a UnixIO socket with a given path or filedescriptor or it can
> use a TCP socket on the given port or filedescriptor.

The control channel is separate from the data channel. The proxy relays it
unchanged except for `CMD_SET_DATAFD`.

### Sources

- TPM 2.0 Library, Part 1 and Part 3, version 184, Trusted Computing Group,
  March 2025: [Part 1][p1], [Part 3][p3].
- QEMU 11.0.3, [`backends/tpm/tpm_emulator.c`][qemu].
- swtpm 0.10.2, [`swtpm(8)`][swtpm].

[p1]: https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-1-Version-184_pub.pdf
[p3]: https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-3-Version-184_pub.pdf
[qemu]: https://gitlab.com/qemu-project/qemu/-/blob/v11.0.3/backends/tpm/tpm_emulator.c
[swtpm]: https://manpages.debian.org/swtpm.8
