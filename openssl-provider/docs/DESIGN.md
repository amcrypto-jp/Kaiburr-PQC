# Design notes

## Algorithm boundary

The implementation follows the paper, and its outputs match the paper's pinned C
artifact; it is not a generic ML-KEM parameter guess. `n=256`, `q=3329`, the NTT
tables, symmetric functions, and FO construction remain unchanged. The lattice
dimension `256*k` selects a parameter set at compile time and determines `k`, `t`,
and all sizes (`src/common/params.h`). Each combination of parameter set and
arithmetic backend has its own symbol prefix and is linked into one provider.

### Encodings

- `ek = ByteEncode12(t_hat) || rho`, length `384*k + 32`.
- `dkPKE = ByteEncode12(s_hat)`, length `384*k`.
- `dk = dkPKE || ek || H(ek) || z`, length `768*k + 96`.
- `c = ByteEncode12(u) || ByteEncode12(v)`, length `384*(k+1)`.
- Shared secrets, `rho`, `sigma`, `z`, `m`, and `r` are 32 bytes.

There is no ciphertext compression or decompression. Matrix generation absorbs
`rho || x || y` into SHAKE-128 and rejection-samples 12-bit little-endian
fields. Key generation absorbs `G(d || byte(k))` to obtain `(rho,sigma)`.

Noise nonces restart at zero for each K-PKE operation:

- key generation: `s = 0..k-1`, `e = k..2k-1`;
- encryption: ephemeral secret `0..k-1`, vector error `k..2k-1`, final error
  `2k`.

The accumulator is reduced after each pointwise product. This is deliberately
more conservative than necessary but follows the paper's reference/AVX2
correctness fix for large `k`.

### Message decoding and failure probability

The ring has odd modulus 3329. The decoder chooses the nearer representative
of 0 and 1665, with ties going to zero. It returns one for residues 833 through
2496 inclusive. For transmitted one and error `E=+832`, the residue is 2497
and decodes to zero. The event that either transmitted bit could fail is
`E mod 3329` in `[832,2496]`.

Under the paper's independent `f(t)` noise model, the error in a single
coefficient is a sum of `2 * 256 * k` independent products of two noise
samples and one independent final sample. The product law is symmetric.
Convolving these laws, summing over the failure residues and multiplying by
256 gives log2 union bounds of approximately −133.497, −133.967 and −139.744
for ranks 7, 18 and 24. Counting both signs at magnitude 832 and every larger
magnitude gives conservative values of −133.342, −133.811 and −139.581.
The factor of 256 uses the union bound across coefficients and requires no
independence between them.

### Streamed matrix generation

Unlike the paper's C and Jasmin code, and like its ACC implementation, the
provider does not retain the `k * k` matrix. `matrix_mul()` expands entries from
`rho || x || y` and immediately accumulates their products with the input vector.
For output row `i` and column `j`, non-transposed generation uses `(x,y) = (j,i)`
and transposed generation uses `(i,j)`, exactly as in the original matrix
generator. The same initial SHAKE block count and incremental rejection-sampling
loop are used, so the byte stream and accepted coefficients are unchanged.

The streamed implementation is checked against the external KAT digests and, on
each backend, against an entry-by-entry definition of the product with inputs
that maximize the accumulator. A stored matrix would add 288 KiB.

### Stack and heap use

The other K-PKE vectors and polynomials, at most `4k+3` polynomials, and the
re-encrypted ciphertext of decapsulation are not on the stack either. Every
backend entry point takes a caller-provided workspace of `KAIBURR_SCRATCH_BYTES(k)`
bytes at any alignment (`src/kem_api.h`): about 19, 45, and 59 KiB for
`k = 7, 18, 24`. The provider allocates one per operation and frees it with
`OPENSSL_clear_free()`. This matters because libssl runs the key exchange in an
OpenSSL async job when an application enables `SSL_MODE_ASYNC`, and such a job
has a 32 KiB stack, allocated from the heap without a guard page: an overflow
corrupts the heap instead of faulting.

For GCC builds with per-object call-graph data, `stack-usage` sums the
compiler-visible C frames in the compiled arithmetic objects for each rank,
including Keccak and CPA decryption, and enforces 8 KiB per operation. GCC 15
Release measured 2,704 bytes for scalar and 7,392 bytes for AVX2. GCC and Clang
also reject individual arithmetic C frames above 8 KiB. Diagnostic builds
enable optimization for the AVX2 four-way permutation and rejection sampler
to limit spills. Assembly, external routines, and the TLS caller contribute
additional stack use. The `async-tls`
test runs TLS 1.3 handshakes for all six groups in async mode, on job stacks of the
size that OpenSSL requests with a guard page below them, and allows each group at
most 8 KiB more than an X25519 handshake: how much libssl itself needs depends on
the OpenSSL version. With OpenSSL 3.5 on x86-64, complete handshakes used 8.2 KiB
in Release and 9.3 KiB in Debug builds, for every group and both backends, against
8.0 KiB for X25519 and 10.0 KiB for X25519MLKEM768. OpenSSL 4.0 and 4.1 need
14.0 KiB for X25519, and 16.2 KiB with Kaiburr.

## AVX2 implementation

`src/avx2/` contains adapted upstream AVX2 arithmetic, assembly
NTT/invNTT/basemul/reduction routines, four-way Keccak, and the rejection sampler.
Matrix generation retains bounded workspaces: it walks the `k * k` entries in row
order and expands four at a time, so a batch may span two rows and only the last
one can be partial (for `k=7`). Noise polynomials are also expanded four at a time;
both backends decode the noise bits with the same portable code. Per-term
reduction prevents large-rank accumulator overflow.

AVX2 uses a permuted NTT representation. Public and private keys therefore use
the upstream `ntttobytes`/`nttfrombytes` routines, while ciphertext uses
separate standard-order 12-bit functions after inverse NTT. The standard packer
also applies the upstream conditional subtract-`q`, which is necessary when
truncated reduction leaves a coefficient exactly equal to 3329.

Decapsulation sends all 12-bit ciphertext vector coefficients, including 4095,
through the forward NTT. For an input lane of magnitude at most `B`, multiplying
by a centered twiddle in `ntt.S` gives a signed high word of magnitude at most
`ceil(1664 * B / 65536)`. The signed high word of the low correction word
times 3329 has magnitude at most 1665. Each butterfly intermediate is bounded
by their sum plus `B`. Iterating this bound through seven stages from 4095
gives 17465, within a signed 16-bit lane. The private operand in the following
base multiplication is canonical. Re-encryption compares against the original
ciphertext bytes. The AVX2 arithmetic tests check the high/low twiddle pairs
used by the assembly and compare full-width inputs against schoolbook products.

`KAIBURR_ENABLE_AVX2` controls inclusion. Each provider instance selects AVX2
only when the runtime CPU supports it; otherwise it uses the scalar reference
path without changing keys, ciphertexts, or protocol encodings. The `avx2-kat`
and `arith-avx2-*` tests call the AVX2 code directly, and `dispatch` verifies which
provider instance executed each operation, so that none of them can accidentally
validate only the fallback.

## OpenSSL provider architecture

- `src/provider.c`: parameter registry, algorithm discovery, provider lifecycle,
  and `TLS-GROUP` capabilities.
- `src/keymgmt.c`: variant-specific constructors and generation wrappers around
  shared keymgmt code.
- `src/kem.c`: pure Kaiburr KEM dispatch and strict output/input buffer handling.
- `src/hybrid_keymgmt.c`, `src/hybrid_kem.c`: composite Kaiburr–X25519 key
  management and KEM dispatch using the application's selected X25519 provider.
- `src/common/`: K-PKE, FO transform, noise decoding, and SHA-3 code shared by both
  backends, derived from upstream Kyber with local Kaiburr changes.
- `src/ref/`, `src/avx2/`: the two arithmetic backends.

Each key object knows its immutable variant and stores raw public/private
buffers plus an optional 64-byte generation seed. Private buffers and retained
seeds use OpenSSL secure allocation and clear-free, including sources supplied
to EVP parameter export. A private import validates
canonical `dkPKE`/`ek` coefficients and `H(ek)`, then tests the embedded public
key against the private key with an encapsulation and decapsulation. The hybrid
test compares all 64 bytes. The default `import-pct=random` draws fresh coins.
`import-pct=fixed` uses a public test challenge for offline imports. A failed
test discards the staged key. A seed import regenerates both keys and checks any
simultaneously supplied expanded key. Public-only imports support encapsulation
and also require canonical coefficients. As with ML-KEM in OpenSSL, public data
alone satisfies a keypair selection, which OpenSSL uses for raw public keys; a
private-only selection requires actual private material (`seed` or `priv`).
Provided octet parameters must contain non-null data of the exact advertised
length; an empty parameter is not equivalent to an omitted parameter. Keys are
immutable once material is installed. TLS sets the encoded public key on an empty
peer key.

Key objects are reference counted, and a KEM context holds a reference to the key
it was initialized with. OpenSSL does not guarantee that the provider-side key
outlives the operation: when a key belongs to another library context, OpenSSL
exports it into a cache entry that it may replace or free while the KEM context
still exists.

`OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY` is the raw public key on this experimental
wire format. `EVP_PKEY_get1_encoded_public_key()` and
`EVP_PKEY_set1_encoded_public_key()` therefore work for TLS without ASN.1.

The KEM context consumes `ikmE` once. Kaiburr generates random seeds and
encapsulation coins with `EVP_RAND_generate()` at 256-bit strength on
`RAND_get0_private(child)`. This calls the selected DRBG directly even if a
legacy random method is installed in the process. `OSSL_LIB_CTX_new_child()`
mirrors the parent's explicitly loaded providers and default properties. The
first load of Kaiburr configures its child's DRBG selection. Per-operation
queries apply to the outer algorithm. Nested X25519 generation, import and
derive use `x25519-properties`, and the X25519 backend manages its own entropy.

OpenSSL can attach DRBG and algorithm-fetch cleanup callbacks to the worker
using the child. Each RNG or X25519 operation using the child context brackets
that use with a per-instance, per-thread depth count. On leaving the last
scope the same worker calls `OPENSSL_thread_stop_ex(child)`. This also handles
nested backend calls and overlapping OpenSSL ASYNC jobs on one worker. The
instance's shared primary DRBG and the application context each retain their
own lifetime.

Hybrid keys and their duplicates share the immutable X25519 handle. Either
private encoding obtains the scalar from that handle. An explicitly seeded key
may retain the 64-byte Kaiburr seed. Ordinary hybrid generation stores only
expanded Kaiburr material. With `retain-seed=0` all keys discard generation
seeds after generation or import. By default an instance exposes and self-tests
the three pure KEMs. Loading with `enable-hybrid=1` adds the Draft01 suites.

Known-answer tests compare SHA3-256 digests of every output, computed with the
provider's own Keccak, so the pure tests need nothing from other providers. A
failure in an explicit `OSSL_PROVIDER_self_test()` latches this provider
instance into an error state, reported by `OSSL_PROV_PARAM_STATUS`. Provider
queries no longer advertise Kaiburr algorithms or TLS groups. Capability
enumeration still succeeds so it does not disable other providers' TLS groups.
Already fetched methods check the latch on entry to key or KEM operations.
The error queue distinguishes a known-answer mismatch from an incomplete test,
such as an allocation failure or unavailable X25519 implementation. Both
require a fresh provider instance after the cause has been corrected.

Explicit ciphertext lengths are mandatory at decapsulation to prevent the
fixed-size reference routine from reading beyond a short input. Invalid but
correctly sized ciphertexts return an implicit-rejection secret successfully;
they are not subjected to the public-key canonicality check.

Secret-bearing provider buffers, noise/FO workspaces, PRF inputs, one-shot
Keccak states, and accumulator temporaries are explicitly cleansed in their
owning functions, and the per-operation workspace once more when it is freed. This is defense in depth: it does not cover registers or copies
that the compiler spills.

Only `OSSL_provider_init` is exported by the shared module.

## TLS integration

The `TLS-GROUP` capability maps each private-use group ID to its keymgmt name,
sets `tls-group-is-kem=1`, and restricts the groups to TLS 1.3.

1. The client generates a key pair and sends the raw public key.
2. The server encapsulates to that key and sends the ciphertext.
3. The client decapsulates the ciphertext.
4. Both peers use the shared secret in the TLS 1.3 key schedule.

EVP `security-bits` and TLS `tls-group-sec-bits` both report 256. This
provider rating reflects Kaiburr's 32-byte encapsulation input and shared
secret. Draft01 adopts the rating of its post-quantum component, following
OpenSSL's convention for ML-KEM hybrids. Its two 32-byte secrets feed the TLS
key schedule. [OpenSSL group definitions](https://github.com/openssl/openssl/blob/openssl-3.5.5/providers/common/capabilities.c)

The variant table in `src/provider.c` records the paper's classical and quantum
Core-SVP estimates and the base-2 logarithm of the cheapest modeled lattice
attack. Pure and hybrid keys expose these as read-only EVP parameters. The
provider omits `security-category`, so `EVP_PKEY_get_security_category()`
returns -1 on OpenSSL 3.6 and later.
[Parameter values and EVP names](../README.md#paper-analysis-and-implemented-parameters)

Certificate authentication uses the application's usual certificate provider.
The TLS tests use ECDSA P-384 through security level 4 and P-521 at level 5.

libssl identifies a group by its code point, after enumerating the groups of all
providers. If two providers register the same private-use code point, the first
one found is used for both names, without an error. The code points
`0xFEB0`–`0xFEB5` avoid those of oqs-provider (checked on 2026-11-25, including
its unreleased `main` branch), but there is no registry that could guarantee it.

## Validation strategy

Round trips alone do not detect deterministic nonce or encoding errors, and fixed
vectors alone do not exercise rare values or failure paths. The test suite
therefore combines:

1. fixed external KAT digests from the authors' pinned C implementation;
2. arithmetic tests against independent definitions, exhaustive where the domain
   is small and with worst-case inputs where it is not;
3. EVP tests whose expected values follow from the specification, such as
   `SHAKE256(z || c)` for every class of modified ciphertext, run on both the AVX2
   and the scalar provider;
4. deterministic hybrid vectors independently composed from Kaiburr reference
   operations and default-provider X25519, plus TLS handshakes for all six groups;
5. structure-aware fuzzing that starts from valid keys and ciphertexts and has the
   scalar code and the definitions as oracles.

TLS tests check negotiated group names and application data, not merely group
registration. A test-only provider module injects RNG, X25519, and allocation
failures without production hooks, and also exercises libssl's fatal-alert mapping
when the provider rejects an all-zero X25519 result on each endpoint. The tests
also run under ASan/UBSan and TSan, the compiled arithmetic runs under Valgrind with
secrets marked undefined, and GCC stack-usage budgets and TLS handshakes in async
mode keep the stack use small. Independent Python Draft01 verification and the
configurations that were run are documented in `VALIDATION.md`.

## Production work still required

- Extend functional-correctness and constant-time verification to these exact
  sources; the paper explicitly does not carry ML-KEM's proofs over to Kaiburr.
  Source review, secret-taint tests, and timing screens are recorded in
  `CONSTANT-TIME.md`, but independent and formal assurance remains necessary for
  both backends.
- Use assigned algorithm OIDs and TLS code points before persistent standard
  key encodings or broad wire deployment.
- Independently review the cryptography and constant-time behavior of the
  Kaiburr–X25519 construction in `HYBRID-PROTOCOL.md`
  (`KaiburrHybridTLS13-Draft01`). Deterministic vectors and TLS tests cover
  the composite key management and KEM operations. The concatenated secret
  relies on the TLS 1.3 key schedule.
- Validate stack and heap use for each production compiler and architecture.
  The stack budgets and the async-mode test cover x86-64 only, and every
  operation allocates a workspace of up to 59 KiB.
- Add secure-heap policy and platform-specific entropy/error policy if required
  by the target application. The provider registers runtime pure and hybrid KAT
  self-tests. The corruption tests verify their fail-closed behavior.
