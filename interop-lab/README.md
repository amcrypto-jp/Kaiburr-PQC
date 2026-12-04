# Kaiburr interoperability lab

Transfer a file over HTTP/2 using a Kaiburr–X25519 TLS 1.3 handshake, carry the same transfer through OpenVPN, or point your own TLS client at a running endpoint. The lab uses Kaiburr OpenSSL provider **1.0.0**, stock Apache `mod_ssl` and stock OpenVPN. The key exchange is experimental.

The provider advertises 256 security bits for each Kaiburr–X25519 TLS group. All three groups qualify through OpenSSL security level 5 with a suitable certificate and cipher. The lab runs at the default policy and authenticates both peers with disposable P-256 certificates. Tables 2 and 3 of the paper give the lattice-attack estimates for each Kaiburr component. [Kaiburr paper](https://eprint.iacr.org/2026/2730)

## Transfer your first file

Use x86-64 Linux, Python 3.9+, GnuPG and a local Docker Engine with BuildKit. Put `kaiburr-1.0.0-linux-x86_64-openssl-3.5.5.tar.gz`, `SHA256SUMS` and `SHA256SUMS.asc` in the repository's `dist/` directory. The lab trusts Mounir IDRASSI's bundled release key with fingerprint `B558 05C8 1C87 85E6 A458 ABC4 D6AC 14B0 469F 1B57`. From `interop-lab/`, run the following command.

```sh
./lab
```

The lab verifies the manifest signature with `gpgv`, checks the archive digest and compares the extracted module with its digest in the provider's software bill of materials (SBOM). You can select another archive with `--archive PATH` or `KAIBURR_ARCHIVE`. For a local build, pass the digest printed by the packager with `--archive-sha256` or `KAIBURR_ARCHIVE_SHA256`. The first Docker build uses a pinned Ubuntu base image and a dated package snapshot. [Release downloads](https://github.com/amcrypto-jp/Kaiburr-PQC/releases/tag/v1.0.0) · [Build and verification](../RELEASE.md) · [Dockerfile](Dockerfile)

Two disposable peers start on a private Docker bridge. curl uploads 1 MiB and downloads it on separate, mutually authenticated HTTP/2 connections for each group. The test reads the negotiated group, checks the response from Apache and verifies the SHA-256 of the complete download. It also probes each group's ClientHello and ServerHello sizes.

| Apache listener | Groups | What the test verifies |
| --- | --- | --- |
| Strict, 8443 | `Kaiburr1792X25519Draft01`, `Kaiburr4608X25519Draft01`, `Kaiburr6144X25519Draft01` | All three transfer the file. Clients offering only X25519 or only X25519MLKEM768 receive a TLS alert. A matching client without a certificate also receives a TLS alert. |
| Compatibility, 8444 | All three hybrids, X25519MLKEM768 and X25519 | A provider-free client can select either baseline. A separate request records what an unconfigured curl actually negotiates. |

The Apache configuration and group allowlists are in one file. Apache passes the selected groups to OpenSSL through `SSLOpenSSLConfCmd Groups`. [Lab httpd.conf](peer/httpd.conf) · [Apache mod_ssl manual](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd)

## Try your own client

```sh
./lab serve
```

The runner prints the two randomly allocated **localhost** ports, a temporary directory and a working curl command. Run the printed command in another terminal, or configure your own TLS implementation with these inputs.

| Input | Value |
| --- | --- |
| TCP destination | `127.0.0.1` and the printed strict port |
| TLS | TLS 1.3, SNI and certificate name `server`, ALPN `h2` or `http/1.1` |
| Trust and identity | `ca.pem`, `client.pem`, `client.key` in the printed directory |
| Draft01 NamedGroup | 1792 = `0xFEB3`, 4608 = `0xFEB4`, 6144 = `0xFEB5` |
| Request | `GET /probe.bin` returns 1024 bytes, each `0x4b`. WebDAV PUT and GET also work. |

The printed example uses an OpenSSL-backed HTTP/2 curl on the host. Other clients can read `endpoint.json` from that directory and use the same CA and identity. Ctrl-C removes the peers and temporary credentials. The private-use IDs, exact key-share encoding and deterministic vectors are described in `docs/HYBRID-PROTOCOL.md` inside the provider release. To report an independent result, include the implementation revision, the offered and selected wire IDs, peer verification outcome, and returned byte count or digest.

## Carry the file through OpenVPN

```sh
./lab vpn
```

For each hybrid the runner establishes a point-to-point OpenVPN tunnel over UDP, checks the negotiated TLS group and certificate identity in **both** peer logs, and verifies the AES-256-GCM data cipher. It then checks that Linux routes the peer address through `tun0` and transfers the 1 MiB WebDAV object to that address. Kaiburr participates in control-channel key establishment. OpenVPN encrypts the tunnel traffic with its data-channel cipher. This run requires `/dev/net/tun` and grants `NET_ADMIN` inside the two peers. [OpenVPN settings](peer/vpn-common.conf) · [Release tunnel results](https://github.com/amcrypto-jp/Kaiburr-PQC/releases/download/v1.0.0/kaiburr-pqc-1.0.0-evidence.tar.gz)

## Measure handshake and connection reuse

```sh
./lab measure --samples 100 --seed 2730 --output runs/my-experiment
```

This runs five groups on three network profiles, separately timing full handshakes, resumed handshakes and requests on an existing HTTP/2 connection. The command writes per-request CSV, summary statistics, machine and link metadata, and a standalone SVG. Each output directory must be new. The default is 60 trials per group per profile. Results without an explicit output path go under `runs/`. [Experiment design and sample results](MEASUREMENT.md)

The release evidence includes all 4,500 request records, per-group percentiles, queue counters, and the timing plot. [Download the data and figure](https://github.com/amcrypto-jp/Kaiburr-PQC/releases/download/v1.0.0/kaiburr-pqc-1.0.0-evidence.tar.gz)

The automated workloads use an internal bridge with ephemeral leaf keys generated on their respective peers. Only the interactive `serve` command publishes ports, bound to IPv4 loopback. Network emulation applies to the two container interfaces and requires Linux `sch_netem`. Apache and OpenVPN in this lab use the same provider. The Rust workspace tests all three groups against an independent Rust implementation in both TLS roles. [rustls interoperability tests](../rust/README.md#reproduce-the-interoperability-run)

The lab is licensed under Apache-2.0. [License](LICENSE)
