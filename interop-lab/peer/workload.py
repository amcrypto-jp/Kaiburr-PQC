# SPDX-License-Identifier: Apache-2.0
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import sys

HYBRIDS = [f"Kaiburr{n}X25519Draft01" for n in (1792, 4608, 6144)]
BASELINES = ["X25519", "X25519MLKEM768"]
WIRE_IDS = dict(zip(BASELINES + HYBRIDS, [0x001D, 0x11EC, 0xFEB3, 0xFEB4, 0xFEB5]))
STATES = ["cold", "resumed", "reused"]
MEASURED = ["state", "negotiated_group", "client_resumed", "server_resumed", "new_connections",
            "connection_id", "tcp_us", "appconnect_us", "ttfb_us", "total_us"]
FIELDS = ["profile", "block", "order", "offered_group", "status", "detail", *MEASURED]
PAYLOAD = Path("/run/lab/upload.bin")
DOWNLOAD = Path("/run/lab/download.bin")
SERVER_GROUP = re.compile(r"SSL connection using TLSv1\.3 / \S+ / ([^ /]+)")


def fetch(ip, port, obj, group=None, *, stock=False, cert=True, upload=False, allow_error=False):
    env = os.environ.copy()
    if stock:
        env["OPENSSL_CONF"] = "/dev/null"
        env.pop("OPENSSL_MODULES", None)
    args = ["curl", "-q", "--noproxy", "*", "--resolve", f"server:{port}:{ip}", "--http2",
            "--tlsv1.3", "--tls-max", "1.3", "--cacert", "ca.pem", "--connect-timeout", "5",
            "--max-time", "20", "--silent", "--show-error", "--verbose", "--fail",
            "--write-out", "%{response_code}\t%{http_version}\t%{ssl_verify_result}\t%header{x-lab-verify}"]
    if cert:
        args += ["--cert", "client.pem", "--key", "client.key"]
    if group:
        args += ["--curves", group]
    if upload:
        args += ["--upload-file", str(PAYLOAD)]
    args += ["--output", "/dev/null" if upload else str(DOWNLOAD), f"https://server:{port}/{obj}"]
    proc = subprocess.run(args, capture_output=True, text=True, env=env, timeout=25)
    if allow_error:
        return proc
    fields = proc.stdout.split("\t")
    found = SERVER_GROUP.search(proc.stderr)
    if (proc.returncode or len(fields) != 4 or fields[1:] != ["2", "0", "SUCCESS"] or not found
            or (group and found[1].casefold() != group.casefold())):
        raise RuntimeError(f"curl verification failed ({proc.returncode}, {fields})\n{proc.stderr[-2200:]}")
    return {"http": int(fields[0]), "negotiated": found[1]}


def roundtrip(ip, port, group, *, stock=False):
    PAYLOAD.write_bytes(hashlib.shake_256(b"Kaiburr interoperability lab: WebDAV").digest(1024 * 1024))
    expected = hashlib.sha256(PAYLOAD.read_bytes()).hexdigest()
    obj = "object-" + group + ".bin"
    put = fetch(ip, port, obj, group, stock=stock, upload=True)
    get = fetch(ip, port, obj, group, stock=stock)
    digest = hashlib.sha256(DOWNLOAD.read_bytes()).hexdigest()
    if put["http"] not in (201, 204) or get["http"] != 200 or digest != expected:
        raise RuntimeError(f"WebDAV object check failed for {group}")
    return {"offered": group, "port": port, "put": put, "get": get, "bytes": PAYLOAD.stat().st_size,
            "sha256": digest, "http_version": "2", "tls_version": "1.3", "client_verify": "SUCCESS"}


def rejection(ip, group, pattern, *, cert, stock):
    p = fetch(ip, 8443, "probe.bin", group, stock=stock, cert=cert, allow_error=True)
    if p.returncode == 0 or not p.stdout.startswith("000\t") or not re.search(pattern, p.stderr, re.I):
        raise RuntimeError(f"expected TLS rejection for {group}, cert={cert}: {p.returncode}\n{p.stderr[-2200:]}")
    return {"offered": group, "client_certificate": cert, "http": 0, "curl_exit": p.returncode,
            "tls_alert": re.search(pattern, p.stderr, re.I)[0].lower()}


def server_key_share(trace):
    # Follow the public ServerHello fields to its key_share extension (RFC 8446).
    block = re.search(r"(?m)^<<< [^\n]*\], ServerHello\r?\n((?:[ \t]+(?:[0-9a-fA-F]{2}[ \t]*)+\r?\n)+)", trace)
    if not block:
        raise ValueError("missing ServerHello bytes")
    data = bytes.fromhex(block[1])
    if len(data) < 44 or data[0] != 2 or int.from_bytes(data[1:4], "big") != len(data) - 4:
        raise ValueError("invalid ServerHello length")
    pos = 39 + data[38] + 3  # skip legacy_session_id_echo, cipher suite and compression
    if pos + 2 > len(data) or pos + 2 + int.from_bytes(data[pos:pos + 2], "big") != len(data):
        raise ValueError("invalid ServerHello extension vector")
    pos += 2
    while pos + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, pos)
        pos += 4
        if pos + size > len(data):
            break
        if kind == 51 and size >= 4:
            group_id, share_size = struct.unpack_from("!HH", data, pos)
            if share_size == size - 4:
                return group_id, share_size
        pos += size
    raise ValueError("missing ServerHello key share")


def hello_sizes(ip, group, port):
    args = ["openssl", "s_client", "-connect", f"{ip}:{port}", "-servername", "server", "-verify_hostname",
            "server", "-verify_return_error", "-CAfile", "ca.pem", "-cert", "client.pem", "-key", "client.key",
            "-alpn", "h2", "-groups", group, "-tls1_3", "-no_ticket", "-msg"]
    proc = subprocess.run(args, input=b"", capture_output=True, timeout=12)
    # The server can send binary HTTP/2 SETTINGS alongside the -msg transcript.
    trace = (proc.stdout + b"\n" + proc.stderr).decode("ascii", errors="replace")
    group_id, share_size = server_key_share(trace)
    if (proc.returncode or group_id != WIRE_IDS[group]
            or "ALPN protocol: h2" not in trace or "Verify return code: 0 (ok)" not in trace):
        raise RuntimeError(f"could not verify the {group} OpenSSL handshake")
    result = {"group": group, "wire_id": f"0x{group_id:04X}", "server_key_share_bytes": share_size}
    for kind in ("ClientHello", "ServerHello"):
        matches = re.findall(r"Handshake \[length\s+([0-9A-Fa-f]+)\], " + kind + r"\b", trace)
        if len(matches) != 1:
            raise RuntimeError(f"expected one {kind} for {group}, observed {len(matches)}")
        result[kind] = int(matches[0], 16)
    return result


def webdav(ip):
    transfers = [roundtrip(ip, 8443, g) for g in HYBRIDS]
    transfers += [roundtrip(ip, 8444, g, stock=True) for g in BASELINES]
    controls = [rejection(ip, g, r"alert handshake failure", cert=True, stock=True) for g in BASELINES]
    controls.append(rejection(ip, HYBRIDS[0], r"alert certificate required", cert=False, stock=False))
    default = fetch(ip, 8444, "probe.bin", stock=True)
    if default["http"] != 200 or default["negotiated"].casefold() not in {g.casefold() for g in BASELINES}:
        raise RuntimeError(f"unexpected provider-free default group: {default}")
    hellos = [hello_sizes(ip, row["offered"], row["port"]) for row in transfers]
    return {"transfers": transfers, "strict_rejections": controls, "compatibility_default": default,
            "openssl_hello_bytes": hellos}


def measure(ip, profile, blocks, seed):
    rng = random.Random(seed)
    writer = csv.DictWriter(sys.stdout, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for block in range(1, blocks + 1):
        groups = BASELINES + HYBRIDS
        rng.shuffle(groups)
        for order, group in enumerate(groups, 1):
            proc = subprocess.run(["lab-bench", group, ip], capture_output=True, text=True)
            rows = list(csv.DictReader(proc.stdout.splitlines(), fieldnames=MEASURED))
            if len(rows) > len(STATES) or [r["state"] for r in rows] != STATES[:len(rows)]:
                raise RuntimeError("unrecognized output from lab-bench")
            for i, state in enumerate(STATES):
                row = {"profile": profile, "block": block, "order": order, "offered_group": group}
                if i < len(rows):
                    row.update(rows[i], status="ok")
                elif i == len(rows):
                    row.update(state=state, status="error", detail=proc.stderr.strip() or f"exit {proc.returncode}")
                else:
                    row.update(state=state, status="skipped", detail="preceding request failed")
                writer.writerow(row)
        sys.stdout.flush()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["webdav", "roundtrip", "measure"])
    parser.add_argument("ip")
    parser.add_argument("--group", choices=HYBRIDS)
    parser.add_argument("--profile")
    parser.add_argument("--samples", type=int)
    parser.add_argument("--seed", type=int)
    args = parser.parse_args()
    if args.action == "measure":
        measure(args.ip, args.profile, args.samples, args.seed)
    else:
        result = webdav(args.ip) if args.action == "webdav" else roundtrip(args.ip, 8443, args.group)
        print(json.dumps(result))
