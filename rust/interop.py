#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise both rustls roles against the Kaiburr 1.0.0 OpenSSL release."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
GROUPS = {f"Kaiburr{n}X25519Draft01": f"0x{0xfeb3+i:04X}" for i, n in enumerate((1792, 4608, 6144))}
BODY = b"K" * 1024
WEBDAV = hashlib.shake_256(b"Kaiburr interoperability lab: WebDAV").digest(1024 * 1024)
CLEAN = {key: value for key, value in os.environ.items()
         if key not in ("OPENSSL_MODULES", "OPENSSL_CONF", "SSLKEYLOGFILE", "CURL_SSL_BACKEND")}
CLEAN["OPENSSL_CONF"] = os.devnull


def run(args, *, env=CLEAN, cwd=ROOT, check=True, timeout=20):
    proc = subprocess.run(args, cwd=cwd, env=env, capture_output=True, timeout=timeout)
    if check and proc.returncode:
        raise RuntimeError(f"{args[0]} exited {proc.returncode}\n{proc.stderr.decode(errors='replace')[-2000:]}")
    return proc


@contextmanager
def listening(args, logfile, ready, *, cwd=ROOT, env=CLEAN, timeout=20):
    with logfile.open("wb") as log:
        proc = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                text = logfile.read_text(errors="replace")
                match = re.search(ready, text, re.M)
                if match:
                    yield proc, match, text
                    return
                if proc.poll() is not None:
                    raise RuntimeError(f"{args[0]} exited before listening\n{text[-2000:]}")
                time.sleep(.05)
            raise RuntimeError(f"timeout starting {args[0]}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def test_pki(directory):
    directory.mkdir(mode=0o700)
    def openssl(*args):
        run(["openssl", *args], cwd=directory)
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc", "-sha256"]
    openssl("req", "-x509", *ec, "-days", "1", "-subj", "/CN=rustls interoperability test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
            "-keyout", "ca.key", "-out", "ca.pem")
    for serial, role in enumerate(("server", "client"), 2):
        openssl("req", "-new", *ec, "-subj", "/CN="+role, "-keyout", role+".key", "-out", role+".csr")
        usage = "serverAuth\nsubjectAltName=DNS:server" if role == "server" else "clientAuth"
        (directory/"ext").write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\n")
        openssl("x509", "-req", "-in", role+".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", str(serial),
                "-days", "1", "-sha256", "-extfile", "ext", "-out", role+".pem")
    (directory/"ca.key").unlink()


def observation(text, role, group, handshake, *, method="GET", status=200, payload=BODY):
    line = re.search(r"^OK (.*)$", text, re.M)
    if not line:
        raise RuntimeError(f"missing rustls success report: {text[-800:]}")
    data = dict(pair.split("=", 1) for pair in line[1].split())
    expected = {"role": role, "group": group, "id": GROUPS[group], "tls": "1.3", "alpn": "http/1.1",
                "handshake": handshake, "peer": "verified", "method": method, "http": str(status),
                "bytes": str(len(payload)), "sha256": hashlib.sha256(payload).hexdigest()}
    if data != expected:
        raise RuntimeError(f"unexpected rustls report: {data}")
    return data


def openssl_client(exe, directory, env, group, offered, work, *, rejection=None):
    logfile = work/"rustls-server.log"
    with listening([exe, "server", group, "127.0.0.1:0", directory], logfile, r"^LISTEN 127\.0\.0\.1:(\d+)$") as (server, ready, _):
        port = ready[1]
        args = ["curl", "-q", "--noproxy", "*", "--resolve", f"server:{port}:127.0.0.1", "--http1.1",
                "--tlsv1.3", "--tls-max", "1.3", "--cacert", str(directory/"ca.pem"), "--curves", offered,
                "--fail", "--silent", "--show-error", "--verbose", "--connect-timeout", "5", "--max-time", "12"]
        if rejection != "missing client certificate":
            args += ["--key", str(directory/"client.key"), "--cert", str(directory/"client.pem")]
        result = run([*args, f"https://server:{port}/probe.bin"], env=env, check=False)
        rc = server.wait(timeout=15)
        server_log = logfile.read_text(errors="replace")
    transcript = result.stderr.decode(errors="replace")
    if rejection:
        cause = {"disjoint groups": "NoKxGroupsInCommon", "missing client certificate": "NoCertificatesPresented"}[rejection]
        if rc == 0 or result.returncode == 0 or result.stdout or cause not in server_log:
            raise RuntimeError(f"unexpected result for {rejection}: rustls={server_log[-900:]} curl={transcript[-900:]}")
        return {"case": rejection, "rustls_role": "server", "rustls_error": cause, "curl_exit": result.returncode}
    selected = re.search(r"SSL connection using TLSv1\.3 / \S+ / ([^ /]+)", transcript)
    if rc or result.returncode or result.stdout != BODY or not selected or selected[1] != group:
        raise RuntimeError(f"OpenSSL-to-rustls exchange failed\n{transcript[-1300:]}\n{server_log[-800:]}")
    handshake = "hrr" if ":" in offered else "full"
    data = observation(server_log, "server", group, handshake)
    data.update(openssl_peer="curl", openssl_negotiated=selected[1])
    return data


def client_retry(exe, directory, env, work):
    first, group = list(GROUPS)[:2]
    # s_server's -HTTP uses a file containing the complete response. Client
    # authentication is required by -Verify and confirmed in its verification log.
    (work/"probe.bin").write_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nX-Lab-Verify: SUCCESS\r\n"
                                  b"Connection: close\r\n\r\n" + BODY)
    logfile = work/"openssl-server.log"
    cmd = ["openssl", "s_server", "-accept", "127.0.0.1:0", "-naccept", "1", "-HTTP", "-http_server_binmode",
           "-tls1_3", "-alpn", "http/1.1", "-groups", group, "-Verify", "1", "-verify_return_error",
           "-CAfile", directory/"ca.pem", "-cert", directory/"server.pem", "-key", directory/"server.key"]
    with listening(cmd, logfile, r"^ACCEPT 127\.0\.0\.1:(\d+)", env=env, cwd=work) as (server, ready, _):
        result = run([exe, "client", first+","+group, "127.0.0.1:"+ready[1], directory])
        if server.wait(timeout=15) or not re.search(r"depth=0\s+CN\s*=\s*client", logfile.read_text(errors="replace")):
            raise RuntimeError("s_server did not confirm the client certificate")
    data = observation(result.stdout.decode(), "client", group, "hrr")
    data["openssl_peer"] = "s_server"
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", type=Path, default=ROOT.parent/"interop-lab",
                        help="Kaiburr interoperability lab directory")
    parser.add_argument("--archive", type=Path, help="provider 1.0.0 Linux x86-64 / OpenSSL 3.5.5 archive")
    parser.add_argument("--archive-sha256", help="independently trusted provider archive digest")
    parser.add_argument("--output", type=Path, help="write verification results to a new JSON file")
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error("choose a new output file")
    lab = args.lab.resolve()/"lab"
    if not lab.is_file():
        parser.error("pass --lab PATH to the interoperability lab checkout")
    run(["cargo", "build", "--release", "--locked", "--example", "peer"], timeout=600)
    metadata = json.loads(run(["cargo", "metadata", "--locked", "--format-version", "1"]).stdout)
    exe = Path(metadata["target_directory"])/"release/examples/peer"
    with tempfile.TemporaryDirectory(prefix="rustls-kaiburr-") as tmp:
        work = Path(tmp)
        pki = work/"pki"
        test_pki(pki)
        cmd = [lab, "serve", "--output", work/"lab-run"]
        if args.archive:
            cmd.extend(["--archive", args.archive.resolve()])
        if args.archive_sha256:
            cmd.extend(["--archive-sha256", args.archive_sha256])
        with listening(cmd, work/"lab.log", r"^Press Ctrl-C", timeout=900, cwd=lab.parent) as (_, _, startup):
            files = Path(re.search(r"^Client files: (.+)$", startup, re.M)[1])
            endpoint = json.loads((files/"endpoint.json").read_text())
            address = f"127.0.0.1:{endpoint['ports']['strict']}"
            env = dict(CLEAN, OPENSSL_CONF=str(files/"openssl.cnf"), OPENSSL_MODULES=str(files))
            checked = []
            transfers = []
            for group in GROUPS:
                result = run([exe, "client", group, address, files])
                data = observation(result.stdout.decode(), "client", group, "full")
                data["openssl_peer"] = "Apache"
                checked.append(data)
                checked.append(openssl_client(exe, pki, env, group, group, work))
                bulk = run([exe, "webdav", group, address, files]).stdout.decode().splitlines()
                if len(bulk) != 2:
                    raise RuntimeError("expected a separate PUT and GET report")
                transfers.append({"openssl_peer": "Apache",
                                  "put": observation(bulk[0], "client", group, "full", method="PUT", status=201, payload=WEBDAV),
                                  "get": observation(bulk[1], "client", group, "full", payload=WEBDAV)})
                print(f"{group}: both TLS directions and 1 MiB WebDAV round trip verified", flush=True)
            a, b = list(GROUPS)[:2]
            checked.append(client_retry(exe, pki, env, work))
            checked.append(openssl_client(exe, pki, env, b, a+":"+b, work))
            controls = [openssl_client(exe, pki, env, a, "X25519", work, rejection="disjoint groups"),
                        openssl_client(exe, pki, env, a, a, work, rejection="missing client certificate")]
            info = json.loads((work/"lab-run/metadata.json").read_text())
            packages = [p for p in info["packages"] if p.startswith(("apache2=", "openssl="))]
            versions = {p["name"]: p["version"] for p in metadata["packages"]
                        if p["name"] in {"rustls", "rustls-kaiburr", "kaiburr-kem", "x25519-dalek", "sha3", "shake"}}
            report = {"verified_utc": datetime.now(timezone.utc).isoformat(),
                      "rust": run(["rustc", "--version"]).stdout.decode().strip(), "crates": versions,
                      "cargo_lock_sha256": hashlib.sha256((ROOT/"Cargo.lock").read_bytes()).hexdigest(),
                      "provider": info["provider_version"], "source_commit": info["source_commit"],
                      "archive_sha256": info["archive_sha256"],
                      "module_sha256": info["module_sha256"], "apache_peer_packages": packages,
                      "lab_image": info["image"], "lab_runner_sha256": info["source_sha256"]["lab"],
                      "apache_config_sha256": info["source_sha256"]["peer/httpd.conf"],
                      "openssl_cli": run(["openssl", "version"]).stdout.decode().strip(),
                      "curl": run(["curl", "--version"]).stdout.decode().splitlines()[0],
                      "handshakes": checked, "webdav_transfers": transfers, "controls": controls}
    if args.output:
        with args.output.open("x") as dest:
            json.dump(report, dest, indent=2)
            dest.write("\n")
    connections = len(checked) + 2 * len(transfers)
    retries = sum(item["handshake"] == "hrr" for item in checked)
    print(f"Verified {connections} fresh TLS connections including {retries} HelloRetryRequests, "
          f"and {len(controls)} expected TLS rejections.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
