# Validation and independent interoperability

## Test suite

| CTest | What it checks |
|---|---|
| `arith-{ref,avx2}-{1792,4608,6144}` | Arithmetic against independent definitions: reduction, serialization, every sampler input, every message-decoding threshold, NTT products against schoolbook multiplication, dot and matrix products with inputs that maximize the accumulator, and the comparison, selection, and zeroization helpers at every position. |
| `ref-kat`, `avx2-kat` | External Kaiburr known-answer digests, called directly on each backend. |
| `avx2-diff` | Scalar/AVX2 comparison and four-way SHAKE against one-way SHAKE. |
| `provider` | Pure Kaiburr EVP, import/export, and negative tests. |
| `hybrid` | Deterministic Draft01 vectors and exact rejection secrets. |
| `behavior`, `behavior-scalar` | Implicit rejection equals `SHAKE256(z \|\| c)` for modifications throughout the ciphertext and for non-canonical ones. Checks cover fresh randomness, one-shot inputs, redundant key material, public-only keys, duplication and export. All six algorithms report the paper's per-set lattice estimates through EVP and a 256-bit rating through EVP and TLS. Runs on the normal and forced-scalar providers. |
| `secure-export` | Secure-heap classification of the seed and expanded private key after EVP export for all six algorithms, with the secure heap enabled before and after key generation. |
| `component-policy` | TLS with an export-denying X25519 provider, seeded key and duplicate export policy, normalized-scalar round trips, seed retention opt-out, offline imports, and configuration readback on repeated and fresh provider loads. |
| `child-context` | A worker verifies child DRBG retirement after pure random generation and a seeded X25519 fetch, then outlives destruction of the provider on another thread. With legacy RAND methods enabled, a refusing process-wide bytes callback receives no Kaiburr requests. |
| `dispatch` | Interoperability of AVX2 and scalar instances, asserting which provider executed each operation. |
| `lifetime` | KEM contexts outliving the provider-side key object they were initialized with. |
| `selftest` | Runtime KATs, see below. |
| `provider-contract` | Malformed EVP parameters, one-shot input, provider discovery, and separate child DRBG configuration. |
| `failure-injection` | RNG and X25519 failures with partial-secret checks, and persistent failure after an invalid result on valid X25519 KAT inputs. |
| `oom` | Countdown allocation failures across generation, operations, imports, and self-tests. |
| `concurrency` | EVP and TLS in parallel with shared and independent contexts. |
| `tls` | TLS 1.3 handshakes and application data for all six groups, HelloRetryRequest, tampered and malformed key shares, and alerts for X25519 rejection on both sides. All six groups and the ML-KEM-1024 control negotiate at levels 1–5. The X25519 control negotiates through level 3 and is filtered at levels 4 and 5. |
| `async-tls` | The same handshakes in OpenSSL's async mode (`SSL_MODE_ASYNC`), with the normal and the forced-scalar provider, on async-job stacks of the size that OpenSSL allocates (32 KiB) with a guard page below them. Each group may use at most 8 KiB more stack than an X25519 handshake in the same process. Skipped under sanitizers, which do not follow the stack switches. |
| `fuzz-smoke` | Deterministic run of the structure-aware fuzz target, asserting that every operation was both accepted and rejected where it can be. |
| `ct-taint-{ref,avx2}` | Secret-dependent branches and addresses, see `CONSTANT-TIME.md`. Needs Valgrind. |
| `avx2-cet-notes` | All AVX2 objects carry the IBT and SHSTK properties. |
| `stack-usage` | 8 KiB per operation summed over the actual GCC arithmetic objects and their compiler-visible C calls. Assembly and library calls are covered by the guarded async test. Per-object graphs are used in non-LTO, non-sanitized GCC builds. |
| `timing`, `avx2-timing` | Optional timing screens, see `CONSTANT-TIME.md`. |

Reproduce with:

```sh
./scripts/build-local.sh
ctest --test-dir build --output-on-failure
```

`./scripts/install-openssl-release.sh 4.0.3` downloads the release tarball,
checks it against a pinned SHA-256 and the OpenSSL release key in
`scripts/keys/openssl-release.asc`, then extracts and builds a fresh copy of those verified bytes and checks the installed CLI and runtime in
`.deps/openssl-4.0.3/prefix`; `scripts/test-openssl-prefix.sh` with that prefix
as its argument then runs the whole table against it. The script builds every
configuration against that tree's headers and libraries and passes a
configuration only if the test programs load its `libcrypto`, so the system
OpenSSL cannot stand in for it.

On Linux x86-64, all 30 GCC Release tests pass with OpenSSL 3.5.5, 4.0.3
and 4.1.0. The independent model comparison on OpenSSL 3.5.5 reproduces
all 12 raw Draft01 vectors byte for byte. Compatibility testing also covers
GCC with OpenSSL 3.5.9 and 3.6.5. On Windows x86-64, the MinGW-w64 scalar
DLL built against OpenSSL 4.1.0 passes the scalar KAT, pure and hybrid EVP
tests, and hybrid TLS with the private-export-denying provider under Wine.

The Linux build matrix in `scripts/test-openssl-prefix.sh` covers these configurations.

| Compiler | Build configurations |
|---|---|
| GCC | Release, scalar-only Release, Debug, unoptimized `Coverage`, MinSizeRel, Release with LTO, and Release with hardening disabled |
| GCC with sanitizers | Debug with ASan, LSan and UBSan, and RelWithDebInfo with TSan |
| Clang | Release, and Debug with ASan, LSan and UBSan |

Sanitizer builds instrument the provider and tests and use the normal OpenSSL
libraries. They skip the Valgrind tests and the guarded fiber test. GCC builds
also check the stack graph where supported. The timing screens are optional.
Clang sanitizer builds need
`-shared-libsan` in the compiler and linker flags, because the provider module
is linked with `--no-undefined`. Where Clang's default sanitizer runtime is
static, as on Ubuntu, `-shared-libsan` leaves the shared runtime off the loader
path, so the test run needs its directory first on `LD_LIBRARY_PATH`:
`/usr/lib/llvm-<N>/lib/clang/<N>/lib/linux`. `scripts/test-openssl-prefix.sh`
sets it. CI repeats the GCC, Clang, sanitizer, fuzzing, and packaging jobs
with OpenSSL 3.5, and runs the whole table against the pinned OpenSSL 4.0.3 and
4.1.0 releases. Other architectures, operating systems, and compilers have not
been tested.

## Draft01 cross-implementation vectors

`tests/independent_hybrid.py` combines the ACC project's Python Kaiburr model
(commit `3319bc27c1df944bcd13bace6fc0814a3e80a899`) with `kyber-py` (commit
`5779f56a3cbb4736498bf7241a609b15e627423e`) and Python `cryptography`. The
Kaiburr and composition checks do not require this provider; `cryptography`
uses an OpenSSL X25519 backend, so the component implementation is not
independent.

With `cryptography` installed for the active Python interpreter, run:

```sh
./scripts/verify-independent-hybrid.sh
./scripts/verify-independent-hybrid.sh --compare-provider \
  build/kaiburr_hybrid_test build/kaiburr.so
```

The first command checks all twelve Draft01 digests: client share, server
share, valid secret, and exact rejection secret for each of the three suites.
The model also checks the rejection output against `SHAKE256(z || modified_ct,
32)`. The second command compares all twelve raw outputs byte for byte against
an actual provider module. The launcher verifies the ACC model by SHA-256
before import and uses only verified Git blobs from the pinned `kyber-py` tree.
The cached inputs under `.deps/` are not vendored or redistributed.

## AVX2 implementation and fallback

`KAIBURR_ENABLE_AVX2` controls the build, and each provider instance uses runtime CPU
detection with scalar fallback. `avx2-kat` and `arith-avx2-*` test all three variants
independently of the provider's selection logic. Runtime dispatch requires AVX2,
BMI2, and POPCNT. Tests that call AVX2 code directly return 77 and are skipped when
the full ISA set is unavailable.

EVP operations usually run in the provider instance that owns the key, so fetching a
KEM from another instance does not mean that it is used. `dispatch` therefore compares
`EVP_PKEY_CTX_get0_provider()` with the expected instance before each operation.

## Runtime provider self-tests

`src/selftest.c` registers `OSSL_FUNC_PROVIDER_SELF_TEST` and runs all three pure and
all three hybrid KATs when hybrids are enabled, with the inputs of the external tests. Each covers key
generation, encapsulation, decapsulation, and implicit rejection, and compares one
SHA3-256 digest of all outputs. The expected digests were computed with a separate
Python implementation of the paper, which is not part of this repository. The provider
obtains the application's self-test callback via
`OSSL_FUNC_CORE_GET_LIBCTX` and `OSSL_FUNC_SELF_TEST_CB`, ensuring corruption callbacks
operate on the parent OpenSSL context rather than an unrelated child context.

`tests/selftest_test.c` verifies:

- normal `OSSL_PROVIDER_self_test()` succeeds;
- corrupting any single output of any KAT is detected and latches failure on the same
  provider instance, even after removing the corruption callback;
- previously initialized generation and KEM contexts, as well as key
  validation, export, and duplication, cannot continue using that instance;
- new queries advertise no Kaiburr operations or groups, but default-provider
  X25519 TLS still succeeds in the same library context;
- an unavailable X25519 implementation latches failure, including after the
  implementation is subsequently loaded;
- a fresh provider instance passes again.

The KAT is invoked explicitly, not on provider load. A latched failure is
reported through `OSSL_PROV_PARAM_STATUS`. The latch does not cancel calls
already in progress, and the checks are not a FIPS validation claim.

## Failure-injection boundary

`kaiburr_test.so` is built only when tests are enabled. Its compile-time-only
hooks inject:

- `KAIBURR_TEST_FAIL_RAND`: pure and hybrid DRBG failures;
- `KAIBURR_TEST_FAIL_X25519`: random X25519 key-generation failure after the
  Kaiburr shared-secret half has already been produced;
- `KAIBURR_TEST_FAIL_OPERATION`: deterministic post-start KEM failure used to
  verify complete secret cleanup;
- `KAIBURR_TEST_X25519_ZERO_RESULT`: an X25519 backend that returns success
  with an all-zero result.

`tests/failure_test.c` checks that rejected operations release no partial
secret, including both KEM directions with the all-zero result. `tests/tls_test.c`
uses that same hook to check the alerts emitted by libssl on both sides.
Normal operations succeed after the injected failure is removed. `tests/oom_test.c`
additionally uses `KAIBURR_TEST_FAIL_ALLOC_AFTER` to sweep provider allocation
failures on both pure and hybrid key paths. It distinguishes initialization failures
from operation-stage failures and adds an explicit post-start KEM failure to verify
partial-secret cleanup. The self-test allocation sweep checks that an
incomplete test disables its instance and uses a fresh one for each trial.
ASan/LSan validates these sweeps for leaks.

The DRBG hook also refuses requests for fewer than 32 bytes or for less than 256-bit
strength, so operations that draw less randomness than they need fail the tests.

Production `kaiburr.so` is compiled without `KAIBURR_TEST_HOOKS` and without
the `EVP_RAND_generate` test-wrapper definition. It contains no failure-hook
environment names or wrapper symbols, and only `kaiburr.so` is installed.

## Fuzzing and concurrency

Random bytes are almost never a well-formed key, so `tests/fuzz_kem.c` starts most
inputs from valid keys and ciphertexts and lets the fuzzer patch them, optionally
restoring canonical coefficients or `H(ek)`. It covers public and private imports,
`EVP_PKEY_set1_encoded_public_key()`, seeds, encapsulation, decapsulation, and lengths
for all six algorithms. For expanded imports the scalar code independently
computes the expected result of the fixed pairwise challenge, in addition to
checking the encoding. Rejected Kaiburr ciphertexts must give `SHAKE256(z || c)`.

Run the deterministic version with CTest, or a full Clang/libFuzzer campaign with:

```sh
./scripts/run-libfuzzer.sh 300
```

The libFuzzer target links the provider statically, instrumented with coverage, ASan,
and UBSan, and registers it with `OSSL_PROVIDER_add_builtin()`. At exit it prints how
many inputs of each kind were accepted, so that a target that merely rejects
everything is noticeable. A 25-minute run with two workers executed about
326,000 inputs without a finding.

`tests/concurrency_test.c` runs EVP and TLS operations in six group-specific
threads, first with a shared `OSSL_LIB_CTX` and then with independent contexts.
It performs a sequential first-use pass to complete OpenSSL method/cache
initialization before starting worker threads. The whole suite passes under TSan:

```sh
cmake -S . -B build/tsan -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS='-fsanitize=thread -fno-omit-frame-pointer' \
  -DCMAKE_EXE_LINKER_FLAGS='-fsanitize=thread' \
  -DCMAKE_MODULE_LINKER_FLAGS='-fsanitize=thread'
cmake --build build/tsan --parallel
TSAN_OPTIONS=halt_on_error=1 ctest --test-dir build/tsan --output-on-failure
```

Use the local OpenSSL include/library arguments from `scripts/build-local.sh`
when development headers are extracted under `.deps/`.

## Constant-time checks

`tests/ct_taint.c` runs the arithmetic of both backends under Valgrind with all secret
inputs marked as undefined, and `tests/timing_test.c` compares valid and
implicit-rejection decapsulation with a dudect-style screening threshold.
Methodology, results, and limitations are recorded in `CONSTANT-TIME.md`. Neither
covers hybrid composition, and this is not a formal constant-time proof.

## Reproducible release validation

`./scripts/package-release.sh` compares two clean Release builds and staged
installs on one host, checks the installed module against the production build,
then validates and retains the staged package. Validation checks the complete
stage inventory, ELF hardening, manifest hashes and production build identity.
`tests/release_validation.sh` exercises extra files, links, directories, a
renamed and rehashed fault-injection module and malformed or incomplete
manifests under `PYTHONOPTIMIZE=2`. Packaging requires
a clean Git tree; ordinary and SBOM-enabled builds also work from source
archives without Git. See `RELEASE.md` for the exact checks and toolchain.

## Remaining assurance work

These tests provide strong interoperability and failure-path evidence, but do
not amount to a functional-correctness proof, a constant-time proof, or evidence of
broad production robustness. Longer fuzzing and concurrency campaigns, CI on other
platforms, release-binary side-channel analysis, and independent cryptographic review
remain separate production-readiness activities.
