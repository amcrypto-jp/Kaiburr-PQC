# Release and reproducibility guide

## Build options

- `CMAKE_BUILD_TYPE` (default `Release`).
- `KAIBURR_ENABLE_HARDENING` (default `ON`): stack protector, stack-clash
  protection and CET (`-fcf-protection=full`) where supported, and
  `_FORTIFY_SOURCE=3` for optimized non-Debug C compilation.
- `KAIBURR_ENABLE_REPRODUCIBLE` (default `ON`): file, debug, and macro prefix
  maps to remove source-tree paths from the binary.
- `KAIBURR_ENABLE_AVX2`: runtime-selected AVX2 with scalar fallback on x86-64
  System V ELF and Mach-O targets. Windows uses scalar arithmetic.
- `KAIBURR_ENABLE_TIMING_TESTS`: optional scalar and AVX2 timing tests.
- `KAIBURR_ENABLE_FUZZERS`: the libFuzzer target; use `scripts/run-libfuzzer.sh`.
- `KAIBURR_GENERATE_SBOM` (default `OFF`): generate and install CycloneDX 1.5
  metadata. Release packaging enables it explicitly.
- `KAIBURR_WARNINGS_AS_ERRORS` (default `OFF` for downstream builds): enabled
  by the project's build scripts and CI.

The linker uses full RELRO, immediate binding, no executable stack, and a version
script exporting only `OSSL_provider_init`.

## Reproducible package

On GNU/Linux with a matching OpenSSL toolchain (3.5 or newer), GNU binutils and
Python 3, run from a clean Git checkout:

```sh
./scripts/package-release.sh
```

The script runs the tests in two clean Release build directories on the same
host. It compares the provider modules and SBOMs byte for byte, stages both
installs, compares installed paths and file contents, and verifies that the
staged module matches the twice-built production target byte for byte. It
validates one staged tree and moves it unchanged to `build/package`. This checks local
reproducibility, not reproducibility across toolchains or distributions.
To select a private OpenSSL installation, set `OPENSSL_ROOT_DIR=/path/to/prefix`
for packaging and standalone validation. The release scripts use that prefix's
headers, shared libraries and CLI. The GNU/Linux validator requires agreement
between the selected CLI/runtime ABI, the SBOM, and the module's direct
`libcrypto.so.3` or `libcrypto.so.4` dependency. CI exercises packaging and
negative fixtures for both ABIs, including a non-default install layout.

The generated `sbom.json` records the provider hash, compiler and linked
OpenSSL versions, build options, source commit if available, a source-tree
content marker, and third-party provenance. The reproducible UUIDv5 serial
binds the canonical document content, including the module digest and options. Git builds hash tracked source
files; builds from source archives without Git metadata remain supported.
Packaging requires a clean Git checkout, while CMake can install directly from
an archive. The script respects relative `CMAKE_INSTALL_LIBDIR` and
`CMAKE_INSTALL_DOCDIR` environment overrides.

Packaging also writes a GNU/Linux archive in `build/`, named for the provider
version, architecture and linked OpenSSL version. The archive uses the release
commit timestamp and prints its SHA-256 on completion.

The validator requires the expected versioned `OSSL_provider_init` export,
a non-executable GNU stack, full RELRO (`GNU_RELRO` and immediate binding),
no `TEXTREL`, `RPATH` or `RUNPATH`, the expected direct GNU/Linux dependencies, and
the CET properties (IBT, SHSTK) that the system's C library has. It checks the
supported CycloneDX 1.5 fields, requires exact manifest entries and verified hashes
for the provider, documentation, example config and license/provenance notices.
Run standalone validation against a dedicated package staging directory. The
validator checks the entire tree, including hidden files, links and empty
directories, against the expected inventory. It checks the provider's
production build identifier, installed Markdown links and default algorithm registration, then loads
the module by absolute path with hybrids enabled in a fresh process. It invokes
`OSSL_PROVIDER_self_test()` and checks a random EVP key generation, encapsulation
and decapsulation for Kaiburr-1792 and its Draft01 hybrid against that module.
The probe uses Python's standard-library `ctypes` and the selected libcrypto ABI.
The manifest and build identifier are self-reported. Authenticating a
distributed binary requires an independently trusted digest or signature.
CI also tests that the gate rejects a renamed fault-injection module even when
the staged manifest records its hash.

The installed documentation preserves the source layout, including `docs/`,
`examples/openssl.cnf`, the project `LICENSE`, and the upstream grant and
notices in `third_party/kyber/`. The validator accepts
explicit module and documentation paths for `lib64` and multiarch layouts.

## Source publication

The source distribution contains the complete Kaiburr-PQC repository. Its
`openssl-provider/` directory builds directly with CMake. The release guide
includes the commands for the source, provider binaries and interoperability
results. [Kaiburr-PQC release guide](https://github.com/amcrypto-jp/Kaiburr-PQC/blob/main/RELEASE.md)

## Review boundaries

Reproducibility and packaging checks do not replace independent cryptographic
and constant-time review. The results in `CONSTANT-TIME.md` are screening evidence,
not a formal proof. Production deployment still requires an
independent review of Kaiburr-specific arithmetic, the Draft01 hybrid protocol,
and the exact production binaries.
