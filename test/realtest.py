#!/usr/bin/env python3
"""Real integration test for franken-tpm.

Real swtpm, real /dev/tpmrm0, real AMD EK certificate. No mocks.

The claim under test: a guest that asks the proxy for its endorsement key
gets the host TPM's real EK, so the AMD certificate AMD issues for that key
describes the guest's key as well. That is the difference between a genuine
manufacturer chain and a locally signed one.

Run as root, because /dev/tpmrm0 is root:tss 0660.

    sudo python3 test/realtest.py [--ek-cert /tmp/amd-ek.der]
"""
import argparse
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROXY = os.path.join(HERE, "..", "target", "release", "franken-tpm")

CMD_SET_DATAFD = 0x10
CMD_INIT = 0x01
CC_STARTUP = 0x00000144
CC_CREATEPRIMARY = 0x00000131
CC_NV_READPUBLIC = 0x00000169
CC_NV_READ = 0x0000014E
CC_PCR_READ = 0x0000017E

TPM_RH_ENDORSEMENT = 0x4000000B
TPM_RS_PW = 0x40000009
EK_CERT_INDEX = 0x01C00002


def cmd(code, payload=b"", tag=0x8001):
    body = struct.pack(">HII", tag, 0, code) + payload
    body = body[:2] + struct.pack(">I", len(body)) + body[6:]
    return body


def create_primary(handle, tpl):
    """CreatePrimary with PW auth. Order is handle, auth area, parameters.

    authorizationSize is the byte length of the auth area, not a count.
    """
    auth = struct.pack(">I", TPM_RS_PW) + struct.pack(">H", 0) + bytes([0])
    auth += struct.pack(">H", 0)
    body = struct.pack(">I", handle) + struct.pack(">I", len(auth)) + auth
    body += struct.pack(">H", 4) + struct.pack(">H", 0) + struct.pack(">H", 0)
    body += struct.pack(">H", len(tpl)) + tpl
    body += struct.pack(">H", 0) + struct.pack(">I", 0)
    head = struct.pack(">HII", 0x8002, 0, CC_CREATEPRIMARY)
    out = head + body
    return out[:2] + struct.pack(">I", len(out)) + out[6:]


def read_public(handle):
    """TPMT_PUBLIC for a persistent handle, read straight from the host TPM."""
    c = cmd(0x00000173, struct.pack(">I", handle))
    with open("/dev/tpmrm0", "r+b", buffering=0) as f:
        f.write(c)
        f.flush()
        head = f.read(10)
        size = struct.unpack(">I", head[2:6])[0]
        rest = f.read(size - 10)
    r = head + rest
    rc = struct.unpack(">I", r[6:10])[0]
    if rc:
        raise SystemExit(f"ReadPublic rc=0x{rc:08x}")
    psz = struct.unpack(">H", r[10:12])[0]
    return r[12:12 + psz]


def ek_template():
    """The TCG EK profile template: RSA 2048, restricted, adminWithPolicy."""
    policy = bytes.fromhex(
        "837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa")
    return (struct.pack(">HHI", 0x0001, 0x000B, 0x00040072)
            + struct.pack(">H", len(policy)) + policy
            + struct.pack(">HHHI", 0x0010, 0x0010, 2048, 0)
            + struct.pack(">H", 0))


def unique_of(public):
    """Modulus of an RSA TPMT_PUBLIC.

    TPMT_SYM_DEF_OBJECT is 2 bytes when the algorithm is NULL and 6 bytes
    otherwise, so RSA parms are 10 or 14 bytes. The EK is a storage key with
    AES-CFB, so it is 14.
    """
    nlen = struct.unpack(">H", public[8:10])[0]
    p = 10 + nlen
    alg = struct.unpack(">H", public[p:p + 2])[0]
    sym = 2 if alg == 0x0010 else 6
    off = p + sym + 8
    ulen = struct.unpack(">H", public[off:off + 2])[0]
    return public[off + 2:off + 2 + ulen]


def cert_modulus(path):
    out = subprocess.run(
        ["openssl", "x509", "-inform", "der", "-in", path, "-noout", "-modulus"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    return bytes.fromhex(out.split("=", 1)[1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ek-cert", default="/tmp/amd-ek.der")
    a = ap.parse_args()

    if not os.path.exists(a.ek_cert):
        raise SystemExit(f"missing {a.ek_cert}, run fetch-amd-ek.py first")
    cert_bytes = open(a.ek_cert, "rb").read()

    tmp = tempfile.mkdtemp()
    up = os.path.join(tmp, "swtpm.sock")
    listen = os.path.join(tmp, "proxy.sock")
    state = os.path.join(tmp, "state")
    os.makedirs(state)

    # /usr/bin/swtpm may be the vmw wrapper script; the test needs the real
    # binary, and the wrapper intercepts for a running guest anyway.
    swtpm_bin = os.environ.get("SWTPM_REAL", "/usr/bin/swtpm.real")
    swtpm = subprocess.Popen([
        swtpm_bin, "socket", "--tpm2", "--tpmstate", f"dir={state}",
        "--ctrl", f"type=unixio,path={up},mode=0600",
        "--flags", "not-need-init,startup-clear",
    ])
    time.sleep(0.6)

    proxy = subprocess.Popen(
        [PROXY, "--listen", listen, "--upstream", up,
         "--host-tpm", "/dev/tpmrm0", "--ek-cert", a.ek_cert, "--verbose"],
        stderr=subprocess.PIPE,
    )
    time.sleep(0.5)

    qemu = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    qemu.settimeout(10)
    qemu.connect(listen)

    # Real swtpm requires CMD_INIT before anything else. The mock did not.
    qemu.sendall(struct.pack(">II", CMD_INIT, 1))
    init_ver = struct.unpack(">I", qemu.recv(4))[0]
    x, y = socket.socketpair()
    qemu.sendmsg([struct.pack(">I", CMD_SET_DATAFD)],
                 [(socket.SOL_SOCKET, socket.SCM_RIGHTS, y.fileno().to_bytes(4, "little"))])
    y.close()
    setdatafd_reply = struct.unpack(">I", qemu.recv(4))[0]
    x.settimeout(10)

    def roundtrip(c):
        x.sendall(c)
        head = x.recv(10)
        size = struct.unpack(">I", head[2:6])[0]
        rest = b""
        while len(rest) < size - 10:
            rest += x.recv(size - 10 - len(rest))
        return head + rest

    results = {}

    # Startup so swtpm accepts later commands.
    roundtrip(cmd(CC_STARTUP, struct.pack(">H", 0)))

    # 1. NV_ReadPublic on the EK index advertises the real certificate size.
    # Response: rc, TPM2B_NV_PUBLIC (size, index, nameAlg, attrs, policy,
    # dataSize), TPM2B_NAME.
    r = roundtrip(cmd(CC_NV_READPUBLIC, struct.pack(">I", EK_CERT_INDEX)))
    rc = struct.unpack(">I", r[6:10])[0]
    if rc == 0:
        nv_size = struct.unpack(">H", r[24:26])[0]
    else:
        nv_size = 0
    results["nv_readpublic_size"] = rc == 0 and nv_size == len(cert_bytes)

    # 2. NV_Read returns the manufacturer certificate byte for byte.
    r = roundtrip(cmd(CC_NV_READ, struct.pack(">IIHH", 0x40000001, EK_CERT_INDEX, 64, 0)))
    results["nv_read_first64"] = r[12:12 + 64] == cert_bytes[:64]

    # 3. CreatePrimary on the endorsement hierarchy is answered by the host TPM,
    #    and the key it returns is the one AMD issued the certificate for.
    r = roundtrip(create_primary(TPM_RH_ENDORSEMENT, ek_template()))
    rc = struct.unpack(">I", r[6:10])[0]
    if rc == 0:
        param_size = struct.unpack(">I", r[14:18])[0]
        ep = r[18:18 + param_size]
        ek_pub = ep[2:2 + struct.unpack(">H", ep[0:2])[0]]
        results["createprimary_ok"] = True
        got = unique_of(ek_pub)
        want = cert_modulus(a.ek_cert)
        print("  tpm modulus ", got.hex()[:32])
        print("  cert modulus", want.hex()[:32])
        results["ek_matches_amd_cert"] = got == want
    else:
        print(f"  CreatePrimary rc=0x{rc:08x}")
        results["createprimary_ok"] = False
        results["ek_matches_amd_cert"] = False

    # 4. PCR_Read stays local to swtpm.
    sel = struct.pack(">IHB", 1, 0x000B, 3) + bytes([0x02, 0x00, 0x00])
    r = roundtrip(cmd(CC_PCR_READ, sel))
    results["pcr_read_local"] = struct.unpack(">I", r[6:10])[0] == 0

    print("CMD_INIT reply          : 0x%08x" % init_ver)
    print("SET_DATAFD reply        : 0x%08x" % setdatafd_reply)
    for k, v in results.items():
        print(f"{k:24}: {v}")

    proxy.terminate()
    try:
        err = proxy.stderr.read().decode(errors="replace")
        if err:
            print("--- proxy log ---")
            print(err[-1200:])
    except Exception:
        pass
    swtpm.terminate()
    ok = all(results.values())
    print("\nRESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
