# SPDX-License-Identifier: Apache-2.0
"""Generate short-lived EC credentials in a peer's private /run/lab tmpfs."""
import os
from pathlib import Path
import pwd
import subprocess
import sys

os.umask(0o077)
ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc", "-sha256"]
role = sys.argv[1]


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def sign(name, serial):
    extension = "serverAuth\nsubjectAltName=DNS:server" if name == "server" else "clientAuth"
    Path("leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                f"extendedKeyUsage={extension}\n")
    return openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                   "-set_serial", serial, "-days", "2", "-sha256", "-extfile", "leaf.ext")


if role in ("server", "client"):
    openssl("req", "-new", *ec, "-subj", "/CN=" + role, "-keyout", role + ".key", "-out", role + ".csr")
    if role == "server":
        openssl("req", "-x509", *ec, "-subj", "/CN=Kaiburr interoperability lab CA", "-days", "2",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                "-keyout", "ca.key", "-out", "ca.pem")
        Path("server.pem").write_bytes(sign("server", "2"))
        account = pwd.getpwnam("www-data")
        for directory in ("www", "locks"):
            Path(directory).mkdir()
            os.chown(directory, account.pw_uid, account.pw_gid)
        Path("www/probe.bin").write_bytes(b"K" * 1024)
        Path("www/probe.bin").chmod(0o644)
elif role == "sign-client":
    Path("client.csr").write_bytes(sys.stdin.buffer.read())
    sys.stdout.buffer.write(sign("client", "3"))
    Path("ca.key").unlink()
else:
    sys.exit("unknown PKI operation")
