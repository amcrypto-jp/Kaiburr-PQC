# Kaiburr provider for OpenSSL

This research provider implements the three Kaiburr parameter sets proposed by
Swechchha Adhikari, Vadim Lyubashevsky, and Peter Schwabe. The authors scale
ML-KEM to give its underlying module-LWE problem a larger margin against future
advances in lattice attacks. For Kaiburr-6144 they estimate **1717 classical
and 1557 quantum bits of Core-SVP hardness**. Its 9,248-byte public key and
9,600-byte ciphertext are both smaller than FrodoKEM-640's.
[Kaiburr: ML-KEM at (much) higher security, IACR 2026/2730](https://eprint.iacr.org/2026/2730)

Provider version 1.0.0 supports OpenSSL 3.5 and newer. The reference PDF has
SHA-256 `77748f235d5a548ece6cae88cc24416de8573de2464772a1d70751303987a8de`.

The provider supports:

- OpenSSL `EVP_PKEY` key generation, raw import/export, duplication, matching,
  and validation;
- `EVP_PKEY_encapsulate()` and `EVP_PKEY_decapsulate()`;
- deterministic key generation and encapsulation for KATs;
- on-demand pure and hybrid known-answer tests that disable the instance on failure;
- provider-discovered pure-KEM and Kaiburr–X25519 hybrid TLS 1.3 groups;
- scalar C arithmetic with streamed matrix generation and no external runtime
  dependency beyond OpenSSL;
- optional AVX2 arithmetic and four-way Keccak with runtime CPU detection and a
  scalar fallback (`KAIBURR_ENABLE_AVX2`).

Both backends reproduce known-answer vectors generated with the authors' C code.
The paper also studies hybrids with FrodoKEM. The optional Kaiburr–X25519
suites are this project's TLS 1.3 extension and use private-use group IDs.
The release package targets GNU/Linux on x86-64. [Validation and platform
results](docs/VALIDATION.md) · [Security policy](SECURITY.md)

## Paper analysis and implemented parameters

Kaiburr keeps ML-KEM/Kyber's ring `Z_3329[X]/(X^256+1)`, NTT, SHAKE/SHA-3
primitives, and FO transform. It makes three changes:

1. increases module rank to `k = 7, 18, 24`;
2. replaces CBD noise with the paper's `f(t)` distribution;
3. removes ciphertext compression, encoding both `u` and `v` at 12 bits per
   coefficient.

| Algorithm | k | t | Public key | Private key | Ciphertext | Secret |
|---|---:|---:|---:|---:|---:|---:|
| Kaiburr-1792 | 7 | 4 | 2,720 B | 5,472 B | 3,072 B | 32 B |
| Kaiburr-4608 | 18 | 6 | 6,944 B | 13,920 B | 7,296 B | 32 B |
| Kaiburr-6144 | 24 | 8 | 9,248 B | 18,528 B | 9,600 B | 32 B |

Table 2 of the paper estimates the cost of solving module-LWE using classical
and quantum lattice sieving. Table 3 gives the cheapest attack found by the
lattice estimator under the MATZOV cost model. Table 6 gives the verified
decryption-failure bounds.

| Algorithm | Core-SVP bits, classical / quantum | Lattice estimator, log₂(cost) | Verified failure bound |
|---|---:|---:|---:|
| Kaiburr-1792 | 479 / 434 | 467.3 (dual hybrid) | 2^-133 |
| Kaiburr-4608 | 1281 / 1162 | 1268.9 (BDD) | 2^-133 |
| Kaiburr-6144 | 1717 / 1557 | 1694.3 (BDD) | 2^-139 |

Given a Kaiburr-6144 key,
`EVP_PKEY_get_int_param(key, "kaiburr-core-svp-quantum-bits", &bits)` sets
`bits` to 1557. Use `kaiburr-core-svp-classical-bits` for the classical
estimate. To read the cheapest attack's log₂(cost), pass
`kaiburr-lattice-estimator-log2` as an `OSSL_PARAM_double` to
`EVP_PKEY_get_params()`. All three parameters are read-only. A Draft01 key
reports its Kaiburr component's estimates.

For OpenSSL's conventional `security-bits` field, the provider reports **256**
for all three KEMs. Each uses a 32-byte encapsulation input
`m` and produces a 32-byte shared secret. Exhaustive search of `m` takes at
most 2^256 classical trials, even at the largest module rank. The Draft01
hybrids inherit the Kaiburr rating. All six TLS groups are eligible through
level 5 under OpenSSL's default security callback when the certificate and
cipher also meet the level.
The paper assigns Kaiburr no NIST security category, so the provider leaves
that field unset. [OpenSSL key-strength definition](https://docs.openssl.org/3.5/man7/provider-keymgmt/#common-information-parameters) ·
[TLS security levels](https://docs.openssl.org/3.5/man3/SSL_CTX_set_security_level/#default-callback-behaviour)

All three sets meet the authors' decryption-failure target of less than
2^-128. Accounting for the implemented decoder's tie at residue `2497`
preserves the whole-bit bounds in the table under the paper's independent
noise model. [Decoder and probability calculation](docs/DESIGN.md#message-decoding-and-failure-probability)

For every coefficient, `f(t)` consumes `t` uniform bits `a1..at`, LSB first,
and computes:

```text
(2*at - 1) * (1 - a1 + 2 * product(a1 ... a(t-1)))
```

Thus coefficients are in `{-2,-1,0,1,2}`. Noise uses
`SHAKE256(sigma || nonce)` with `32*t` output bytes per polynomial. The matrix
uses SHAKE-128 rejection sampling; `H = SHA3-256` and `G = SHA3-512`.

The encoded private key is `dkPKE || ek || H(ek) || z`. Encapsulation computes
`(K,r) = G(m || H(ek))` and returns `K`; decapsulation re-encrypts and uses
`SHAKE256(z || ciphertext, 32)` for implicit rejection. Larger ranks require a
Barrett reduction after every accumulated matrix/vector product to avoid the
16-bit overflow that an unchanged ML-KEM accumulator would suffer for `k > 4`.
Matrix polynomials are generated one at a time and multiplied immediately into
the appropriate accumulator, so no quadratic `k * k` matrix workspace is
retained. This preserves the exact SHAKE input and rejection-sampling sequence.
The remaining vectors, up to 59 KiB, are kept in a workspace that the provider
allocates for each operation, so that no operation needs more than a few KiB of
stack: in OpenSSL's async mode (`SSL_MODE_ASYNC`), the TLS key exchange runs on a
32 KiB stack.

See [`docs/DESIGN.md`](docs/DESIGN.md) for encoding and provider architecture.
The versioned Kaiburr–X25519 construction is specified in
[`docs/HYBRID-PROTOCOL.md`](docs/HYBRID-PROTOCOL.md); the three Draft01 suites
are implemented as experimental provider groups. Where the source code comes from
is recorded in [`docs/OPTIMIZATION-LICENSE.md`](docs/OPTIMIZATION-LICENSE.md).

## Implementation layout

- `src/provider.c`: provider registration and TLS capabilities.
- `src/keymgmt.c`: key generation, validation, and raw import/export.
- `src/kem.c`: pure Kaiburr EVP encapsulation and decapsulation.
- `src/hybrid_keymgmt.c`, `src/hybrid_kem.c`: composite Kaiburr–X25519 keys and
  hybrid KEM operations.
- `src/selftest.c`: runtime KATs and latched failure state.
- `src/cpu.c`: baseline-ISA runtime feature detection.
- `src/common/`: parameters, noise sampler, K-PKE, and FO transform, compiled
  once for each combination of parameter set and backend.
- `src/ref/`, `src/avx2/`: scalar and AVX2 arithmetic, serialization, matrix
  generation, and noise expansion.
- `src/kaiburr.map`: Linux shared-module export policy.
- `examples/benchmark.c`: CSV benchmark utility.
- `tests/`: known-answer, arithmetic, EVP, negative, constant-time, fuzz, and TLS
  tests.

## Build

Requirements: CMake 3.20+, a C99 compiler, an assembler for the optional AVX2
path, and matching OpenSSL **3.5 or newer** development headers and libraries.
On Debian/Ubuntu releases that ship OpenSSL 3.5 or newer (such as Ubuntu
26.04), the normal setup is:

```sh
sudo apt install build-essential cmake libssl-dev valgrind
cmake -S . -B build
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The default build type is Release. Use `-DKAIBURR_ENABLE_AVX2=OFF` to build only
the scalar implementation. The AVX2 assembly requires the x86-64 System V
ABI on ELF or Mach-O. A MinGW-w64 provider-only build uses the scalar backend
with `-DBUILD_TESTING=OFF -DKAIBURR_BUILD_EXAMPLES=OFF` and matching Windows
OpenSSL headers and import libraries. Valgrind is optional for the Linux test
suite.

If development headers are not installed on Debian/Ubuntu, the helper script
uses `apt-get download` and extracts `libssl-dev` under `.deps/` without root or
system changes:

```sh
./scripts/build-local.sh
```

Important outputs:

```text
build/kaiburr.so       provider module
build/kaiburr_bench    EVP benchmark utility
build/kaiburr_ref_kat  reference KAT test
```

### Tests

The test suite covers:

- SHA-256 known-answer digests generated with the authors' pinned C artifact
  (`swechchhaad/kaiburr-c`, commit
  `21c01b890c346301d7cfc4265274d361890626ce`), on both backends;
- arithmetic on both backends against independent definitions: every sampler
  input, every message-decoding threshold, NTT products against schoolbook
  multiplication, and matrix products with inputs that maximize the accumulator;
- key generation, every import path, encapsulation, and decapsulation through
  EVP, including the exact implicit-rejection secret for modified ciphertexts,
  with both the AVX2 and the scalar provider;
- the life cycle of keys and contexts across library contexts;
- malformed parameters, lengths, encodings, and inconsistent key material;
- deterministic hybrid vectors, including rejection secrets;
- runtime self-tests with every checked output corrupted in turn;
- RNG and X25519 failures and allocation failures at every point, with no
  partial-secret release;
- concurrent EVP/TLS use with shared and independent library contexts;
- structure-aware fuzzing with the definitions and the scalar code as oracles, as
  a deterministic test and as a libFuzzer target;
- TLS 1.3 handshakes with application data for all six groups, HelloRetryRequest,
  security levels, tampered key shares, and alerts;
- the same handshakes in OpenSSL's async mode, on 32 KiB job stacks with a guard
  page, using at most 8 KiB more stack than X25519;
- secret-dependent branches and memory accesses, with Valgrind;
- CET compatibility of all object files and GCC stack budgets.

They pass on Linux x86-64 with GCC and Clang on OpenSSL 3.5, 4.0, and 4.1, and
with GCC on OpenSSL 3.6. [`docs/VALIDATION.md`](docs/VALIDATION.md) lists the
configurations, how to reproduce them, and what they do not show;
[`docs/CONSTANT-TIME.md`](docs/CONSTANT-TIME.md) covers side channels.
Only `OSSL_provider_init` is exported by the Linux module. TLS tests generate an
ephemeral self-signed certificate and private key in memory; no private-key
fixture is committed to the repository.

## Provider discovery

With the default build directory:

```sh
export OPENSSL_MODULES="$PWD/build"
openssl list -providers -provider kaiburr -provider default
openssl list -kem-algorithms -provider kaiburr -provider default
```

To opt in to the experimental TLS 1.3 hybrids, load the example configuration in
[`examples/openssl.cnf`](examples/openssl.cnf):

```sh
export OPENSSL_CONF="$PWD/examples/openssl.cnf"
export OPENSSL_MODULES="$PWD/build"
openssl list -providers
```

The `default` provider, or another one that offers the DRBG and X25519, **must be
loaded explicitly**, as in these examples. OpenSSL's implicit fallback to
`default` is not visible to the library context that the provider uses
internally, so an application that loads only `kaiburr` can see Kaiburr
operations fail with `unsupported` even though its own X25519 works.

Do not set a Kaiburr-only group globally unless every peer has the same
experimental provider and code-point configuration.

## EVP applications and raw keys

Use algorithm names `Kaiburr-1792`, `Kaiburr-4608`, or `Kaiburr-6144` with
`EVP_PKEY_CTX_new_from_name()` and `EVP_PKEY_CTX_new_from_pkey()`. Kaiburr draws
its random inputs directly from its child library context's private EVP DRBG,
requesting 256-bit strength even in processes that install a legacy `RAND_METHOD`.
The child mirrors explicitly loaded providers and default properties. Configure
the following entries in the Kaiburr provider section, or pass them as UTF-8
strings to `OSSL_PROVIDER_load_ex()`.

| Setting | Effect |
|---|---|
| `enable-hybrid` | Defaults to `0`, exposing only the three pure KEMs and TLS groups. Set to `1` to include the three Draft01 suites in EVP, TLS and explicit provider self-tests. |
| `retain-seed` | Defaults to `1`. Set to `0` to discard generation seeds after key generation or seed import, including explicitly seeded hybrid keys. Private export then contains only the expanded key. |
| `import-pct` | Expanded private-key imports run a pairwise consistency test. The default, `random`, uses fresh encapsulation randomness. Use `fixed` for a reproducible challenge or an offline import. Both modes require the two shared secrets to agree. |
| `x25519-properties` | Selects the provider for nested X25519 key operations, e.g. `provider=default`. The default uses the child's default properties. |
| `drbg`, `drbg-properties` | Select the child's DRBG implementation and property query for Kaiburr seed and encapsulation randomness. An X25519 backend controls its own random key generation. |

The first load of a provider name in a library context sets its configuration.
A later `OSSL_PROVIDER_load_ex()` can return the same active instance even if
the caller requests different settings. Applications that require a particular
policy can create a fresh `OSSL_LIB_CTX`, load the providers there and check
the six settings with `OSSL_PROVIDER_get_params()`. Read `enable-hybrid` and
`retain-seed` as integers and the remaining four as UTF-8 pointers. The default
DRBG name is `CTR-DRBG`. Empty property strings use the child's defaults.
These values describe the configured selection criteria.

A parent context's custom RAND configuration and an outer EVP operation's
property query do not propagate to these nested operations. Load any required
component providers explicitly in the parent. See the example provider
configuration in `examples/openssl.cnf`.

Self-tests run when the application calls `OSSL_PROVIDER_self_test()`. Any
failure permanently disables that instance, including a wrong result, an
unavailable configured X25519 implementation, or an allocation failure during
the test. The instance reports `OSSL_PROV_PARAM_STATUS=0`, withdraws its groups
and algorithms from discovery and rejects subsequent key and KEM operations.
To recover, correct the cause and run the self-test in a fresh library context.

Raw 12-bit polynomial encodings in public and expanded private keys are checked
for canonical coefficients (`0..3328`). For an expanded private key, the
provider verifies the embedded public-key hash, then encapsulates and
decapsulates before accepting it. For hybrids the check covers both components.
When a seed accompanies a key the provider regenerates the key and compares
the supplied material byte for byte. Correctly sized non-canonical
ciphertexts are deliberately not rejected up front; they still follow implicit
rejection.

As with ML-KEM in OpenSSL, public keys can be imported with
`EVP_PKEY_new_raw_public_key_ex()`, `EVP_PKEY_fromdata()`, or
`EVP_PKEY_set1_encoded_public_key()`, and expanded private keys with
`EVP_PKEY_new_raw_private_key_ex()`. Raw key management parameters are:

| Parameter | Size | Purpose |
|---|---:|---|
| `OSSL_PKEY_PARAM_PUB_KEY` (`pub`) | variant public-key size | raw `ek` |
| `OSSL_PKEY_PARAM_PRIV_KEY` (`priv`) | variant private-key size | expanded `dkPKE \|\| ek \|\| H(ek) \|\| z` |
| `OSSL_PKEY_PARAM_ML_KEM_SEED` (`seed`) | 64 B | deterministic `d \|\| z` key generation |
| `OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY` (`encoded-pub-key`) | variant public-key size | TLS public key share |
| `OSSL_KEM_PARAM_IKME` (`ikmE`) | 32 B | one-shot deterministic encapsulation input |

`ikmE` is erased after one encapsulation; subsequent encapsulations use fresh
randomness unless new input is explicitly supplied.

For the `Kaiburr*X25519Draft01` algorithms, the corresponding raw formats are:

| Parameter | Size | Purpose |
|---|---:|---|
| `pub` / `encoded-pub-key` | Kaiburr `ek` + 32 B | `kaiburr_ek \|\| x25519_public` |
| `priv` | Kaiburr `dk` + 32 B | `kaiburr_dk \|\| x25519_private` |
| `seed` | 96 B | test-only `64-byte Kaiburr seed \|\| x25519_private` |
| `ikmE` | 64 B | one-shot `32-byte Kaiburr input \|\| x25519_server_private` |

Ordinary hybrid generation retains the originating X25519 key handle. TLS,
public export, duplication, and pairwise validation work with a backend that
keeps private scalars opaque. For explicitly seeded hybrid keys with retention
enabled, Kaiburr stores the 64-byte Kaiburr portion. Reading either the
combined seed or the expanded private key requires the component to export its
scalar at the time of the request. Both encodings use the backend's exported
representation, which may normalize the bits masked by X25519.

The provider uses OpenSSL secure allocation for retained seeds and expanded
Kaiburr private keys. With a secure heap initialized, the secret values returned
by `EVP_PKEY_todata()` also reside there, even for keys created before heap
initialization. Enable the heap before generating or importing keys to protect
the retained copies as well. Check that the call succeeds **and**
that its output pointer is non-NULL. With OpenSSL 4.1 or later use
`OSSL_PARAM_clear_free()` to release an exported array. On earlier versions
without a secure heap, cleanse each returned private key and seed with
`OPENSSL_cleanse()` before `OSSL_PARAM_free()`. Callers supplying their own
raw-key buffers are responsible for cleansing those buffers.

Hybrid shared secrets are 64 bytes, ordered `kaiburr_ss || x25519_ss`.
Deterministic hybrid seed and `ikmE` inputs are for KATs only and MUST NOT be
used by production TLS operations.

> **Standalone hybrid API warning:** `Kaiburr*X25519Draft01` is a TLS 1.3
> construction, not a general-purpose standalone KEM combiner. The raw
> `kaiburr_ss || x25519_ss` returned by `EVP_PKEY_encapsulate()` is not
> IND-CCA2 outside TLS 1.3's transcript-bound key schedule: modifying one
> component's ciphertext can leave the other component's secret unchanged.
> Applications MUST NOT use these hybrid groups directly via
> `EVP_PKEY_encapsulate()`/`EVP_PKEY_decapsulate()` outside the specified TLS
> 1.3 protocol. Pure Kaiburr EVP operations are not affected by this warning.

**There are deliberately no PEM/DER encoders or made-up algorithm OIDs.** Raw
keys are available through the EVP parameter API, and TLS generates ephemeral
keys internally. Consequently, `openssl genpkey`/`pkey` serialization is not a
supported interface for these keys. Standard OIDs and encoders can be added
after an actual assignment rather than squatting on another organization's
OID arc.

## Benchmark

The benchmark measures complete EVP operations, including context setup,
provider dispatch, allocation, and normal randomness generation. It emits CSV:

```sh
build/kaiburr_bench build all 100
build/kaiburr_bench build Kaiburr-6144 1000 > kaiburr-6144.csv
build/kaiburr_bench build Kaiburr6144X25519Draft01 1000 > hybrid-6144.csv
```

Columns are average microseconds for key generation, encapsulation, and
decapsulation, followed by key/ciphertext sizes. Use a Release build, increase
iterations, pin the CPU, and separate noisy system effects for meaningful
comparisons. AVX2 accelerates the NTT, pointwise products, reduction, rejection
sampling, the Keccak calls for matrix and noise expansion (four at a time),
public-key and private-key serialization, and message conversion. Decoding noise
bits and serializing ciphertexts remain portable C, and nothing is tuned for a
particular CPU, so use these measurements for your own baseline rather than
comparing them directly with the paper's cycle counts.

## TLS 1.3

The provider advertises these **private-use experimental** groups for TLS 1.3.
The last three require `enable-hybrid=1`.

| TLS group name | Code point | OpenSSL KEM algorithm |
|---|---:|---|
| `Kaiburr1792` | `0xFEB0` | `Kaiburr-1792` |
| `Kaiburr4608` | `0xFEB1` | `Kaiburr-4608` |
| `Kaiburr6144` | `0xFEB2` | `Kaiburr-6144` |
| `Kaiburr1792X25519Draft01` | `0xFEB3` | `Kaiburr1792X25519Draft01` |
| `Kaiburr4608X25519Draft01` | `0xFEB4` | `Kaiburr4608X25519Draft01` |
| `Kaiburr6144X25519Draft01` | `0xFEB5` | `Kaiburr6144X25519Draft01` |

Both peers must use the same names and code points. These are not standardized
wire protocols and must not be used on the open Internet expecting third-party
interoperability. Load an application-selected X25519 provider (the default
provider in these examples) for hybrid suites and certificate algorithms.

> **Code-point collisions:** nobody coordinates private-use code points, and
> libssl identifies groups by code point alone. If another loaded provider
> registers the same one, a handshake that requests a Kaiburr group by name can
> silently use the other provider's algorithm. The values above do not occur in
> oqs-provider as of 2026-11-25, but check any other experimental provider that
> you load into the same process.

Example using an RSA certificate for ordinary TLS authentication:

```sh
# Terminal 1
export OPENSSL_MODULES="$PWD/build"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=localhost -keyout server-key.pem -out server-cert.pem
export OPENSSL_CONF="$PWD/examples/openssl.cnf"
openssl s_server -provider kaiburr -provider default \
  -accept 4443 -cert server-cert.pem -key server-key.pem \
  -groups Kaiburr6144X25519Draft01 -tls1_3 -www

# Terminal 2
export OPENSSL_MODULES="$PWD/build"
export OPENSSL_CONF="$PWD/examples/openssl.cnf"
openssl s_client -provider kaiburr -provider default \
  -connect 127.0.0.1:4443 -CAfile server-cert.pem \
  -groups Kaiburr6144X25519Draft01 -tls1_3
```

A successful client reports, for example:

```text
Negotiated TLS1.3 group: Kaiburr6144X25519Draft01
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
```

For an application using a custom `OSSL_LIB_CTX`, load the default provider and
pass `enable-hybrid` as the UTF-8 string `"1"` when loading Kaiburr with
`OSSL_PROVIDER_load_ex()`. Use
`SSL_CTX_new_ex(libctx, NULL, TLS_method())`, followed by
`SSL_CTX_set1_groups_list(ctx, "Kaiburr6144X25519Draft01")`. DTLS and TLS 1.2
are disabled. Substitute `Kaiburr6144` to benchmark the non-hybrid group.

## Release packaging

Use `./scripts/package-release.sh` for two clean reproducible builds, an
installed-artifact check, and an SBOM. See [`docs/RELEASE.md`](docs/RELEASE.md)
for hardening options, validation checks, and remaining independent-review
requirements.

## Source provenance

The low-level sources derive from the dual-licensed upstream Kyber code at the
exact commit named by the paper, with the Kaiburr changes applied on top. The
authors' Kaiburr C fork has no license grant, so none of its code is included. It
was used as an interoperability oracle and to check this code for overlap. See
[`third_party/kyber/NOTICE.md`](third_party/kyber/NOTICE.md) for the origin of
each file and [`docs/OPTIMIZATION-LICENSE.md`](docs/OPTIMIZATION-LICENSE.md) for
the licensing decision. The project is licensed under Apache-2.0; see
[`LICENSE`](LICENSE).
