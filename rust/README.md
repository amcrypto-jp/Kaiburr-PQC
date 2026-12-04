# rustls-kaiburr

Three experimental Kaiburr–X25519 Draft01 key exchange groups for TLS 1.3. A rustls client can connect to Apache running the Kaiburr OpenSSL provider, and an OpenSSL client can connect to a rustls server. Both roles use the public rustls key-exchange API. [rustls SupportedKxGroup](https://docs.rs/rustls/latest/rustls/crypto/trait.SupportedKxGroup.html)

Kaiburr's polynomial arithmetic, noise sampler, key generation, encapsulation and decapsulation are implemented in safe Rust. RustCrypto supplies SHA-3 and SHAKE, and Dalek supplies X25519. The Rust peer runs independently of OpenSSL and the C provider. The examples use rustls's ring backend for record protection and certificate authentication. [Kaiburr paper](https://eprint.iacr.org/2026/2730) · [Kaiburr implementation](kaiburr-kem/src/kem.rs) · [Arithmetic and sampling](kaiburr-kem/src/poly.rs)

| rustls-kaiburr group | Draft01 wire name | Private-use ID | Client share | Server share |
| --- | --- | ---: | ---: | ---: |
| `Group::Kaiburr1792` | `Kaiburr1792X25519Draft01` | `0xFEB3` | 2,752 B | 3,104 B |
| `Group::Kaiburr4608` | `Kaiburr4608X25519Draft01` | `0xFEB4` | 6,976 B | 7,328 B |
| `Group::Kaiburr6144` | `Kaiburr6144X25519Draft01` | `0xFEB5` | 9,280 B | 9,632 B |

The OpenSSL provider advertises 256 security bits for each Draft01 group. All three meet OpenSSL's group-strength requirement through TLS security level 5 when the certificate and cipher also qualify. The paper gives separate classical and quantum lattice-attack estimates for each Kaiburr parameter set. [KEM security estimates](kaiburr-kem/README.md#security-estimates)

The workspace also provides a standalone [Kaiburr KEM crate](kaiburr-kem) and an [age plugin for backup recovery and SOPS secrets](age-plugin-kaiburr).

## Reproduce the interoperability run

The rustls and pure KEM crates require Rust 1.85 or later. The age plugin and full workspace tests require Rust 1.87 or later. To run the cross-stack example, use an x86-64 Linux host with Python 3.9+, Docker, an OpenSSL 3.5.5 CLI, an OpenSSL-backed curl, and the Linux/OpenSSL 3.5.5 release archive. Place the archive and its signed checksum files in the repository's `dist/` directory. The lab verifies the manifest with the project's bundled release key. For a local build, use the archive SHA-256 printed by the packager. The lab's first run builds its pinned Apache image. Its port bindings are local and its credentials are disposable.

```sh
cargo test --workspace --release --locked
./interop.py --output my-interop.json
```

The example run completed **14 authenticated TLS connections** across the two stacks. It also checked two expected TLS rejections. Results include the group read from rustls after the handshake, its wire ID, TLS version, ALPN, handshake kind, application byte count, digest and software versions. [Release evidence, including `evidence/interop.json`](https://github.com/amcrypto-jp/Kaiburr-PQC/releases/download/v1.0.0/kaiburr-pqc-1.0.0-evidence.tar.gz) · [Test runner](interop.py)

| Client → server | Verified exchange |
| --- | --- |
| rustls → Apache/mod_ssl | All three groups. An authenticated 1 KiB GET, then a 1 MiB WebDAV PUT and GET on separate fresh connections for each group. The Rust client compares every downloaded byte against the application fixture. |
| OpenSSL-backed curl → rustls | All three groups. Both endpoints confirm the negotiated group, the Rust server requires a trusted client certificate, and curl verifies the returned 1 KiB object. |
| rustls → OpenSSL s_server and OpenSSL-backed curl → rustls | One HelloRetryRequest in each direction. The client initially sends a 1792 share and the server requests 4608. Both handshakes complete and deliver application data. |
| OpenSSL-backed curl → strict rustls server | A client offering only X25519 and a client omitting its certificate both fail before receiving application data. |

The 1 MiB file matches the fixture used by the OpenSSL interoperability lab. Its SHA-256 is `c2e8014ea83f1428c63dce762458f0e2db40847fe8b67e0830263ce08d88ef58`. The exchanges use HTTP/1.1 and mutual ECDSA P-256 certificate authentication.

## Use the groups in an application

Add this crate as a path dependency and enable the desired record and signature backend in the application's rustls dependency. Replace the groups on a local `CryptoProvider` and give it to the client or server builder. This example requires the 1792 hybrid. To enable multiple suites, list them in preference order. [Group implementation](src/lib.rs) · [Complete client and server](examples/peer.rs)

```rust
use rustls_kaiburr::Group;

let mut provider = rustls::crypto::ring::default_provider();
provider.kx_groups = vec![&Group::Kaiburr1792];
let builder = rustls::ClientConfig::builder_with_provider(provider.into())
    .with_protocol_versions(&[&rustls::version::TLS13])?;
```

To use the Rust client interactively, start `../interop-lab/lab serve` from the Rust workspace. In a second shell in the Rust workspace, set `CLIENT_DIR` to the printed credential directory and `PORT` to the printed strict port.

```sh
cargo run --release --locked --example peer -- webdav 1792 "127.0.0.1:$PORT" "$CLIENT_DIR"
```

The `client` subcommand performs the smaller GET. The `server` subcommand accepts a single mutually authenticated GET and takes a directory containing `ca.pem`, `server.pem` and `server.key`. The automated run generates those credentials separately for the reverse direction.

## Wire profile and assurance

The client sends the Kaiburr public key followed by its 32-byte X25519 public share. The server returns the Kaiburr ciphertext followed by its X25519 public share. The TLS key schedule receives the 32-byte Kaiburr secret followed by the 32-byte X25519 secret. The full Draft01 specification and its deterministic vectors are in `share/doc/kaiburr_provider/docs/HYBRID-PROTOCOL.md` in the provider archive.

The implementation checks complete share lengths, canonical Kaiburr public coefficients and X25519 contributory behavior. It preserves implicit rejection for every correctly sized Kaiburr ciphertext. Each role draws fresh randomness from the operating system for the Kaiburr and X25519 components. Secret polynomials and key material use zeroization on drop, and the comparison and selection used by implicit rejection use `subtle`. The matrix sampler operates on public indices and seeds.

The tests reproduce the pure-KEM transcript digests from the paper authors' C reference and the Draft01 hybrid vectors for all three ranks. They cover the exact message-decoding threshold, rejection secrets, X25519 input decoding, RNG failure, TLS version eligibility and share boundaries. The groups use experimental private-use IDs. Production use needs an independent cryptographic and side-channel review of this Rust implementation. [Test vectors and boundary cases](src/tests.rs) · [FIPS 203 arithmetic and transform](https://csrc.nist.gov/pubs/fips/203/final) · [RFC 7748 X25519](https://www.rfc-editor.org/rfc/rfc7748)

Valgrind Memcheck 3.26.0 on x86-64 reported undefined-value use during a live ring-backed TLS transfer. A separate stock rustls 0.23.46 client using X25519 and ring 0.17.14 also produced this class of warning. Both clients verified the application payload. The source of the warnings remains unresolved.

Licensed under Apache-2.0. [License](LICENSE)
