# Kaiburr-PQC

Kaiburr-PQC implements the three parameter sets from *Kaiburr: ML-KEM at (much) higher security* in C and Rust. The OpenSSL provider and the independent Rust implementation can negotiate the same Kaiburr–X25519 TLS 1.3 groups. The repository also includes a Kaiburr recipient for age and a lab for reproducing file transfers and network measurements. [Paper, IACR ePrint 2026/2730](https://eprint.iacr.org/2026/2730)

| Component | What you can do |
| --- | --- |
| [OpenSSL provider](openssl-provider/README.md) | Use the pure KEMs through EVP or negotiate pure and hybrid TLS 1.3 groups with OpenSSL 3.5 and later. |
| [Rust workspace](rust/README.md) | Use the [standalone KEM](rust/kaiburr-kem/README.md), add the three hybrid groups to rustls, or encrypt files with the [age plugin](rust/age-plugin-kaiburr/README.md). |
| [Interoperability lab](interop-lab/README.md) | Transfer files over HTTP/2 and OpenVPN, connect an independent TLS client, and measure full, resumed and reused connections. |

## Parameters and security

The paper's Tables 2 and 3 estimate the cost of lattice attacks on the Kaiburr component. All three sets produce a 32-byte shared secret.

| Parameter set | Classical Core-SVP bits | Quantum Core-SVP bits | Lattice estimator, log₂(cost) |
| --- | ---: | ---: | ---: |
| Kaiburr-1792 | 479 | 434 | 467.3 |
| Kaiburr-4608 | 1281 | 1162 | 1268.9 |
| Kaiburr-6144 | 1717 | 1557 | 1694.3 |

The OpenSSL provider reports 256 conventional security bits for the three KEMs and their Draft01 hybrids. Its EVP interface also exposes each parameter set's lattice estimates. The Draft01 TLS groups use private-use IDs. The age profile wraps the 16-byte file key defined by age v1. [Provider parameters](openssl-provider/README.md#paper-analysis-and-implemented-parameters) · [TLS wire specification](openssl-provider/docs/HYBRID-PROTOCOL.md) · [age wire specification](rust/age-plugin-kaiburr/SPEC.md)

## Build and test

With CMake, a C compiler and OpenSSL 3.5+ development files, run these commands from the repository root.

```sh
cmake -S openssl-provider -B openssl-provider/build/release -DCMAKE_BUILD_TYPE=Release
cmake --build openssl-provider/build/release --parallel
ctest --test-dir openssl-provider/build/release --output-on-failure
```

With Rust 1.87 or later, test the full Rust workspace, including the deterministic KEM, TLS and age vectors.

```sh
cargo test --manifest-path rust/Cargo.toml --workspace --release --locked
```

Release assets include Linux x86-64 provider binaries, the complete source, and results from the interoperability lab. [Release downloads](https://github.com/amcrypto-jp/Kaiburr-PQC/releases) · [Release verification and reproduction](RELEASE.md) · [Security policy](SECURITY.md) · [License](LICENSE)
