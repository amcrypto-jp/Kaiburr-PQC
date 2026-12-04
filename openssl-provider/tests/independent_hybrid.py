#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
"""Verify Draft01 vectors with the ACC model and OpenSSL-backed X25519.

Run via scripts/verify-independent-hybrid.sh to prepare pinned model sources.
Without --compare-provider this test does not use the Kaiburr OpenSSL provider.
"""

import argparse
from hashlib import sha256, shake_256
from pathlib import Path
import subprocess
import sys

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as error:
    raise SystemExit("Python package 'cryptography' with X25519 support is required") from error

# SHA-256 of client share, server share, valid secret, and rejection secret.
EXPECTED = {
    "kaiburr1792": (
        "4a4817fc15635a7ed6cbe3ed2c122b33f6fbd90b864dc43a1b0bd7aee3549ec6",
        "2190fe6c62f1535096789b80fe13a4f51f2a29548b5d0a0b80e127279b529453",
        "9b036ef359c8416aa1ff1658023b48232ae850b50c00f66dbbfbf0482dbdf550",
        "50c9a9037a97f0ede14aaf39664d316e6491819fab38d68821405cd4d00a4683",
    ),
    "kaiburr4608": (
        "0a0fc5a893fa334bd1533f32331ce6b65ef1de19190f8778958dbe0055eece7c",
        "5ff746e6038d29cffa771244edd531613aa20a55595d7d5dee67b948c3ec4894",
        "7ea6e82ca3fd0bd372d381a4978b1ede8e9aae2ffd14e77e9aeb50bbd27f1ac0",
        "225a3d91eca5739240428b17511f90e2fdec3cd49ff49d862f768d5438b24075",
    ),
    "kaiburr6144": (
        "d6b0a48816399b29af936a9a16a0ef96701e6b94c1407327836d240d8ae8d710",
        "c4df683707a80edd91f4b5aff750948a87377963b8ed669726dd9934a2596ef8",
        "446cf212acff3b50cd3363ae45e45cbb87e3f7f7bcb7abeff0ebbbff76f577e7",
        "c9a5595f441f41cdb8e20fd3d4bb9df128cb279ef8006b0deb2f39e2e28079c1",
    ),
}
K = {"kaiburr1792": 7, "kaiburr4608": 18, "kaiburr6144": 24}


def digest(data):
    return sha256(data).hexdigest()


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def check_model(oracle_dir):
    sys.path[:0] = [str(oracle_dir), str(oracle_dir / "src")]
    from kaiburr_mlkem import INSTANCE_FOR_PARAMS

    vectors = []
    for name, k in K.items():
        kem = INSTANCE_FOR_PARAMS[name]
        seed = bytes((3 * i + k) % 256 for i in range(64))
        seed += bytes((11 * i + 17) % 256 for i in range(32))
        entropy = bytes((7 * i + 1) % 256 for i in range(32))
        entropy += bytes((13 * i + 19) % 256 for i in range(32))

        ek, dk = kem.key_derive(seed[:64])
        kss, ct = kem._encaps_internal(ek, entropy[:32])
        xclient = X25519PrivateKey.from_private_bytes(seed[64:])
        xserver = X25519PrivateKey.from_private_bytes(entropy[32:])
        client = ek + public(xclient)
        server = ct + public(xserver)
        xss = xserver.exchange(xclient.public_key())
        secret = kss + xss
        if kem._decaps_internal(dk, ct) != kss:
            raise SystemExit(f"{name}: valid Kaiburr decapsulation mismatch")
        if xclient.exchange(xserver.public_key()) != xss:
            raise SystemExit(f"{name}: X25519 exchange mismatch")

        # Flip one bit in the Kaiburr ciphertext; the X25519 share is unchanged.
        modified = bytearray(ct)
        modified[17] ^= 0x01
        modified_ct = bytes(modified)
        z = seed[32:64]
        fallback = shake_256(z + modified_ct).digest(32)
        if fallback == kss or kem._decaps_internal(dk, modified_ct) != fallback:
            raise SystemExit(
                f"{name}: implicit rejection must equal SHAKE256(z || modified_ct)"
            )
        rejection = fallback + xss

        suite = f"{name.capitalize()}X25519Draft01"
        labels = ("client", "server", "secret", "rejection")
        values = (client, server, secret, rejection)
        for label, value, expected in zip(labels, values, EXPECTED[name]):
            actual = digest(value)
            if actual != expected:
                raise SystemExit(f"{name}: {label} SHA256 {actual} != {expected}")
            vectors.append((suite, label, value))
        print(f"{suite}: ACC model + OpenSSL-backed X25519 vectors PASS")
        print(f"  rejection SHA256 {digest(rejection)}")
    return vectors


def compare_provider(executable, module, vectors):
    cmd = [str(executable.absolute()), str(module.absolute()), "--emit-vectors"]
    try:
        output = subprocess.check_output(cmd, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"provider vector test failed: {error}") from error

    # Compare the actual provider octets, not just their published digests.
    lines = output.splitlines()
    if len(lines) != len(vectors):
        raise SystemExit(f"provider emitted {len(lines)} vectors, expected {len(vectors)}")
    for line, (suite, label, value) in zip(lines, vectors):
        if line != f"{suite} {label} {value.hex()}":
            raise SystemExit(f"{suite}: raw {label} vector differs from provider")
    print(f"All {len(vectors)} raw Draft01 vectors match the Kaiburr provider byte for byte")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("oracle_dir", type=Path, help="directory of verified oracle inputs")
    parser.add_argument(
        "--compare-provider", nargs=2, type=Path,
        metavar=("EVP_TEST", "PROVIDER_MODULE"),
        help="also compare raw vectors with a built Kaiburr EVP test and module",
    )
    args = parser.parse_args()
    vectors = check_model(args.oracle_dir)
    if args.compare_provider:
        compare_provider(*args.compare_provider, vectors)


if __name__ == "__main__":
    main()
