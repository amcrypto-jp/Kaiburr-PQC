#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-read real, single-chunk age files from stock age and the OpenSSL test peer."""
import argparse
import base64
import hmac
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

HERE = Path(__file__).resolve().parent
TAG = b"amcrypto.jp/age/kaiburr-1792-x25519-v1"
VECTORS = HERE / "vectors"
IDENTITY = b"\x01" + bytes(range(96))
MESSAGE = b"Kaiburr interoperability: independent backup recovery.\n"
LAST_CHUNK = bytes(11) + b"\x01"


def run(args, data=b"", *, env=None, success=True):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=env, timeout=30)
    if (p.returncode == 0) != success:
        raise RuntimeError(f"{Path(args[0]).name} returned {p.returncode}: " +
                           p.stderr.decode(errors="replace")[-800:])
    if not success and p.stdout:
        raise RuntimeError("a failed recipient operation emitted plaintext")
    return p.stdout


def match(a, b, message):
    if not hmac.compare_digest(a, b):
        raise ValueError(message)


def b64(data):
    return base64.b64encode(data).rstrip(b"=")


def unb64(data):
    return base64.b64decode(data + b"=" * (-len(data) % 4), validate=True)


def kdf(file_key, salt, info):
    # RFC 5869, SHA-256 and one output block.
    prk = hmac.digest(salt, file_key, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")


def mac(file_key, prefix):
    return hmac.digest(kdf(file_key, b"", b"header"), prefix, "sha256")


def reference_file(body, file_key):
    encoded = b64(body)
    lines = [encoded[i:i+64] for i in range(0, len(encoded), 64)]
    if len(lines[-1]) == 64:
        lines.append(b"")
    prefix = b"age-encryption.org/v1\n-> " + TAG + b"\n" + b"\n".join(lines) + b"\n---"
    nonce = secrets.token_bytes(16)
    payload = ChaCha20Poly1305(kdf(file_key, nonce, b"payload")).encrypt(LAST_CHUNK, MESSAGE, b"")
    return prefix + b" " + b64(mac(file_key, prefix)) + b"\n" + nonce + payload


def reference_open(archive, peer):
    # This reader handles the single-recipient, single-chunk interoperability fixture.
    header, rest = archive.split(b"\n--- ", 1)
    auth, payload = rest.split(b"\n", 1)
    lines = header.split(b"\n")
    if lines[0] != b"age-encryption.org/v1":
        raise ValueError("unexpected age version")
    start = lines.index(b"-> " + TAG) + 1
    encoded = bytearray()
    for line in lines[start:]:
        encoded.extend(line)
        if len(line) < 64:
            break
    key = peer("unwrap", IDENTITY + unb64(encoded))
    match(mac(key, header + b"\n---"), unb64(auth), "header MAC")
    cipher = ChaCha20Poly1305(kdf(key, payload[:16], b"payload"))
    return cipher.decrypt(LAST_CHUNK, payload[16:], b"")


def host_checks(directory, public_file, identity_file):
    other = directory / "other.key"
    second_public = run(["age-plugin-kaiburr", "keygen", "-o", other])
    saved = other.read_bytes()
    run(["age-plugin-kaiburr", "keygen", "-o", other], success=False)
    match(other.read_bytes(), saved, "keygen overwrote an existing identity")

    # An unrelated stanza and an unrelated identity can each come first.
    recipients = directory / "multiple.txt"
    recipients.write_bytes(second_public + public_file.read_bytes())
    archive = run(["age", "-R", recipients], MESSAGE)
    for identity in (other, identity_file):
        match(run(["age", "-d", "-i", identity], archive), MESSAGE, "multiple recipients")
    archive = run(["age", "-e", "-i", identity_file], MESSAGE)
    match(run(["age", "-d", "-i", other, "-i", identity_file], archive), MESSAGE,
          "encrypting to an identity and trying multiple identities")

    native = directory / "native.key"
    run(["age-keygen", "-o", native])
    recipients.write_bytes(public_file.read_bytes() + run(["age-keygen", "-y", native]))
    archive = run(["age", "-R", recipients], MESSAGE)
    for identity in (native, identity_file):
        match(run(["age", "-d", "-i", identity], archive), MESSAGE, "native PQ compatibility")

    classic = directory / "classic.key"
    run(["age-keygen", "-pq=false", "-o", classic])
    recipients.write_bytes(public_file.read_bytes() + run(["age-keygen", "-y", classic]))
    run(["age", "-R", recipients], MESSAGE, success=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, required=True, help="compiled openssl_peer.c")
    parser.add_argument("--modules", type=Path, required=True, help="directory containing kaiburr.so")
    args = parser.parse_args()
    env = dict(os.environ, OPENSSL_CONF=os.devnull, OPENSSL_MODULES=str(args.modules.resolve()))
    def peer(operation, data, success=True):
        return run([args.peer.resolve(), operation], data, env=env, success=success)

    public = (VECTORS/"recipient.bin").read_bytes()
    body = (VECTORS/"stanza-body.bin").read_bytes()
    known_key = bytes(range(160, 176))
    match(peer("derive", IDENTITY), public, "recipient vector")
    match(peer("wrap", public + bytes(range(96, 160)) + known_key), body, "stanza vector")
    match(peer("unwrap", IDENTITY + body), known_key, "file-key vector")

    identity_file = VECTORS / "identity.txt"
    with tempfile.TemporaryDirectory(prefix="kaiburr-age-interop-") as tmp:
        recipients = Path(tmp) / "recipient.txt"
        recipients.write_bytes(run(["age-plugin-kaiburr", "recipient", identity_file]))
        host_checks(Path(tmp), recipients, identity_file)
        archive = run(["age", "-R", recipients], MESSAGE)
        match(reference_open(archive, peer), MESSAGE, "Rust to OpenSSL")
        file_key = secrets.token_bytes(16)
        body = peer("wrap", public + secrets.token_bytes(64) + file_key)
        match(run(["age", "-d", "-i", identity_file], reference_file(body, file_key)),
              MESSAGE, "OpenSSL to Rust")
        for offset in (0, 3072, 3104, 3135):
            damaged = bytearray(body)
            damaged[offset] ^= 1
            peer("unwrap", IDENTITY + damaged, success=False)
            run(["age", "-d", "-i", identity_file], reference_file(damaged, file_key), success=False)

    print("OpenSSL and Rust matched the reference recipient and stanza vectors.")
    print("Both implementations recovered complete age files from the other.")
    print("Both rejected changes to each component, the wrapped key and the authentication tag.")


if __name__ == "__main__":
    main()
