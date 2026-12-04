# age-plugin-kaiburr 1.0.0

Encrypt a recovery archive with age, or protect deployment secrets in Git with SOPS, using an experimental Kaiburr-1792 + X25519 recipient. The plugin runs locally and uses the workspace's pure Rust KEM. Stock age and SOPS invoke it through the age plugin protocol. The independent OpenSSL implementation is a test peer. [Wire specification and vectors](SPEC.md) · [age plugin protocol](https://c2sp.org/age-plugin)

## Try a backup and restore

From the Rust workspace root, install the plugin with Rust 1.87 or later. Place the executable on the same user's PATH as age or SOPS. The commands below use age 1.4.0. [age releases](https://github.com/FiloSottile/age/releases/tag/v1.4.0)

```sh
cargo install --locked --path age-plugin-kaiburr
age-plugin-kaiburr keygen -o recovery.key > recipient.txt
age -R recipient.txt -o backup.tar.age backup.tar
age -d -i recovery.key -o restored.tar backup.tar.age
sha256sum backup.tar restored.tar
```

The sender needs the public `recipient.txt`. Store `recovery.key` separately for the recipient. Key generation creates a new identity file with owner-only permissions on Unix and refuses to overwrite an existing file. On Windows the directory's access controls govern the identity file. To recreate the public file from the saved identity, run `age-plugin-kaiburr recipient recovery.key > recipient.txt`. Someone restoring a backup needs the plugin, a compatible age executable and the saved identity. Keeping the corresponding software with the recovery instructions makes this experimental format easier to recover later.

The encoded public recipient is 4,423 ASCII characters and fits a stock age recipients file. The age profile implements parameter set 1792. The standalone KEM and rustls crates also support 4608 and 6144. Long-lived recipients allow recovery with a saved identity, including recovery of earlier ciphertexts if that identity is subsequently compromised. An independent cryptographic and side-channel review remains open. [File security scope](SPEC.md#reference-vector)

## SOPS and offline recovery

For SOPS 3.13.3, list the public recipient in an `age` creation rule in `.sops.yaml`, or pass it directly. The private identity belongs outside the deployment repository. [SOPS age integration](https://github.com/getsops/sops/blob/v3.13.3/age/keysource.go)

```sh
sops encrypt --age "$(cat recipient.txt)" deployment.yaml > deployment.enc.yaml
SOPS_AGE_KEY_FILE="$PWD/recovery.key" sops decrypt deployment.enc.yaml
```

Run the disposable examples from the workspace root. The first command needs Python 3.9+, age, SOPS and the plugin on PATH. The second additionally needs Docker and the specified locally available Linux image.

```sh
python3 age-plugin-kaiburr/examples/workflows.py
python3 age-plugin-kaiburr/examples/workflows.py --recovery-image ubuntu:26.04
```

The example encrypts a 1,054,720-byte tar archive. With `--recovery-image`, a fresh, network-disabled container gets the encrypted archive, the saved identity and the two executables. The restored archive's SHA-256 is `18d1ee35f8918d93fb39a44a921f0e658113221c0334297410f0baf41f76acd4`. The SOPS example rotates the data key and replaces the recipient, verifies the new revision with the replacement identity, and checks that the retired identity cannot open it. Existing Git revisions stay decryptable with their original identities.

## Reproduce the interoperability checks

The Rust tests consume and regenerate the fixed vectors. The separate C peer uses the Kaiburr 1.0.0 provider for pure KEM operations and OpenSSL's default provider for X25519, SHA3-256 and ChaCha20-Poly1305. The Python driver uses stock age on the Rust side and independently authenticates the age header and payload on the OpenSSL side. Each side opens a fresh file from the other. Tests also alter each component, the encrypted file key and its authentication tag. Host checks cover multiple identities and recipients, encryption to an identity, compatibility with a native post-quantum recipient, and rejection of a classic-only co-recipient.

From the workspace root on Linux, use OpenSSL 3.5+ development headers, a matching Kaiburr provider module, Python with the `cryptography` package, and stock age.

```sh
cargo test --workspace --release --locked
cargo build --release --locked -p age-plugin-kaiburr
export PATH="$PWD/target/release:$PATH"
cc -O2 -std=c11 -Wall -Wextra age-plugin-kaiburr/interop/openssl_peer.c \
  -o target/openssl-age-peer $(pkg-config --cflags --libs openssl)
python3 age-plugin-kaiburr/interop/verify.py \
  --peer target/openssl-age-peer --modules /path/to/kaiburr/ossl-modules
```

## Recipient overhead

The benchmark encrypts an empty input to 1, 4 or 16 distinct recipients with stock age 1.4.0. It reports the complete on-disk header including the MAC and the wall time for one CLI invocation, including process startup and plugin IPC. Key generation and a warm-up run per case happen outside the measurements. The native comparison uses age's built-in ML-KEM-768 + X25519 recipient.

```sh
python3 age-plugin-kaiburr/examples/benchmark.py --samples 21
```

The release evidence includes median header sizes and CLI times for all six cases in `evidence/age-recipient-overhead.csv`. [Release measurements](https://github.com/amcrypto-jp/Kaiburr-PQC/releases/download/v1.0.0/kaiburr-pqc-1.0.0-evidence.tar.gz)
