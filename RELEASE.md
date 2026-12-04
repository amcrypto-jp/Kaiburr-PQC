# Building and verifying Kaiburr-PQC 1.0.0

The `v1.0.0` tag identifies the C provider, Rust workspace and interoperability lab. The Linux provider archives record that commit, the linked OpenSSL version and installed file hashes in their CycloneDX software bill of materials (SBOM). Measurements belong to the release assets so they can identify the exact archives tested.

## Verify a download

Download the desired assets, `SHA256SUMS` and its detached signature `SHA256SUMS.asc` to `dist/`. The publisher is Mounir IDRASSI. His release key has primary fingerprint **`B558 05C8 1C87 85E6 A458 ABC4 D6AC 14B0 469F 1B57`**. Verify the fingerprint through a trusted channel. From the repository root, run these checks. [Public signing key](keys/kaiburr-release.gpg)

```sh
gpg --show-keys --fingerprint keys/kaiburr-release.gpg
gpgv --keyring "$PWD/keys/kaiburr-release.gpg" dist/SHA256SUMS.asc dist/SHA256SUMS
(cd dist && sha256sum --ignore-missing --check SHA256SUMS)
```

Check that the output lists each downloaded asset as `OK`. The lab can perform these checks for its OpenSSL 3.5.5 archive before loading the module. [Lab instructions](interop-lab/README.md#transfer-your-first-file)

## Build the archives

From a clean checkout of the tag on Linux x86-64, run the following commands at the repository root. They use the system OpenSSL 3.5.5 development files and a separate OpenSSL 4.1.0 installation. The provider's packaging script builds and tests each ABI twice, compares the install trees, validates the package and prints its archive SHA-256. [Provider release guide](openssl-provider/docs/RELEASE.md)

```sh
mkdir -p dist
git archive --format=tar.gz --prefix=Kaiburr-PQC-1.0.0/ \
  -o dist/kaiburr-pqc-1.0.0-source.tar.gz v1.0.0
CMAKE_INSTALL_LIBDIR=lib ./openssl-provider/scripts/package-release.sh
cp openssl-provider/build/kaiburr-1.0.0-linux-x86_64-openssl-3.5.5.tar.gz dist/
OPENSSL_ROOT_DIR=/path/to/openssl-4.1.0 CMAKE_INSTALL_LIBDIR=lib64 \
  ./openssl-provider/scripts/package-release.sh
cp openssl-provider/build/kaiburr-1.0.0-linux-x86_64-openssl-4.1.0.tar.gz dist/
```

## Reproduce the interoperability results

Set `KAIBURR_ARCHIVE_SHA256` to the digest printed by the OpenSSL 3.5.5 packager. Both runners find that archive in `dist/`. With the lab's Docker prerequisites, a Rust toolchain, and the host tools listed in the age plugin guide, create a fresh results directory and run:

```sh
mkdir dist/evidence
cargo test --manifest-path rust/Cargo.toml --workspace --release --locked
./rust/interop.py --output dist/evidence/interop.json
./interop-lab/lab webdav --output dist/evidence/webdav
./interop-lab/lab vpn --output dist/evidence/vpn
./interop-lab/lab measure --samples 100 --seed 2730 --output dist/evidence/network
```

For age, build the plugin and C peer, run the bidirectional file checks with the packaged OpenSSL 3 module, and exercise backup recovery and SOPS rotation. Save the verification output as `age-interop.txt` and `age-recovery.txt` in `dist/evidence/`. Run the six-case benchmark with 21 samples and save the CSV as `age-recipient-overhead.csv`. The Rust workspace guide lists the exact commands and required tools. [age interoperability and benchmarks](rust/age-plugin-kaiburr/README.md)

## Assemble and sign

From the repository root, package the completed evidence directory and produce the checksum manifest. Sign the manifest with the release key.

```sh
tar -C dist -czf dist/kaiburr-pqc-1.0.0-evidence.tar.gz evidence
(cd dist && sha256sum -- *.tar.gz > SHA256SUMS)
gpg --local-user B55805C81C8785E6A458ABC4D6AC14B0469F1B57 --armor --detach-sign \
  --output dist/SHA256SUMS.asc dist/SHA256SUMS
```

Attach the four archives, `SHA256SUMS` and `SHA256SUMS.asc` to the GitHub release for `v1.0.0`. The evidence archive includes the raw observations, the plot and the metadata needed to reproduce or compare a run.
