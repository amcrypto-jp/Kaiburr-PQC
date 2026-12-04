# Constant-time assessment

## Scope and evidence level

This document covers the scalar and AVX2 Kaiburr arithmetic. The evidence consists of
source review, a secret-taint test on the compiled code, and statistical timing
screens.

**None of it is a formal constant-time proof.** It does not cover physical side
channels, masking, speculative execution, or the paper's Jasmin CT/SCT results. The
provider's EVP layer and the hybrid composition were reviewed but not measured, and
X25519 is OpenSSL's.

## Source review

| Path | Relevant property |
|---|---|
| `src/common/noise.c` | `t` is public per variant; loop bounds and bit positions do not depend on sampled bits. The product and the sign use carries and masks. |
| `src/ref/noise_vec.c`, `src/avx2/noise_vec.c` | Nonces and SHAKE output lengths are public. |
| `src/ref/poly.c`, `src/avx2/poly.c` | Message encoding uses masked selection. Decoding rounds with a multiplication, not a division by `q`. |
| `src/ref/matrix.c`, `src/avx2/matrix.c` | Rejection sampling depends on public `rho`, not secret noise. The products with secrets have fixed loops. |
| `src/common/kem.c` | Decapsulation always decrypts, re-encrypts, compares, and computes the rejection PRF before selecting the output secret. |
| `src/common/verify.c` | Ciphertext differences are accumulated without early exit; compiler barriers protect the masked selections. |
| `src/avx2/*.S` | NTT, inverse NTT, pointwise multiplication, and reduction use fixed loops and public constants. |
| `src/keymgmt.c` | Checks of imported private keys examine every coefficient and use `CRYPTO_memcmp()`; only the resulting acceptance decision is public. |
| `src/hybrid_kem.c` | Kaiburr implicit rejection is preserved. X25519 all-zero is a public protocol failure, and partial hybrid secrets are cleansed. |

GCC and Clang Release builds of the arithmetic contain no division instructions.

## Secret-taint test

`tests/ct_taint.c` calls key generation, encapsulation, and decapsulation of valid and
rejected ciphertexts under Valgrind's memcheck, for all variants of one backend. The
seeds `d` and `z`, the message, and the private key's `dkPKE` and `z` are marked as
undefined, so memcheck reports every conditional jump and every memory address that
depends on them, at any distance. Values that are part of a public key or ciphertext
are declared public after they were computed; the only such declaration inside the code
is for `rho` in key generation.

`tests/ct_taint.sh` first runs a control that leaks one bit deliberately and requires
that memcheck reports it. Run both with:

```sh
ctest --test-dir build -R ct-taint --output-on-failure
```

On 2026-11-26 the test was clean for both backends with GCC 15.2 and Clang 21.1 at
`-O1`, `-O2`, `-O3`, `-Os`, `-O3 -funroll-loops`, `-O2 -fno-tree-vectorize`, and
`-O3 -flto`. CI runs it on GCC and Clang Release builds.

The test inspects the compiled code, so its result holds for that compiler and those
options only. A compiler can turn mask-based message encoding into a branch on
message bits. `poly_frommsg()` calls `cmov_int16()` in a separate translation
unit, and `cmov_int16()` uses a compiler barrier. Clang 21 builds pass this
check with link-time optimization. Operand-dependent instruction latency
requires separate analysis.

## Timing screens

`tests/timing_test.c` compares the same private key and valid ciphertext with a
one-bit-modified ciphertext:

1. Generate one deterministic keypair and ciphertext for each variant, flipping
   byte 17 for the implicit-rejection fixture.
2. Interleave valid and modified decapsulation calls in randomized order and
   consume both output secrets independently.
3. Measure each call with `CLOCK_MONOTONIC_RAW` and form the paired difference
   `valid_time - rejection_time` for each adjacent pair.
4. Sort the paired differences and trim 0.1% at each tail without breaking
   pairs.
5. Compute a one-sample t statistic on the paired differences, explicitly
   rejecting non-finite statistics and nonzero means with zero variance.

A conventional dudect-style screening threshold of `|t| = 4.5` is used. This is
a diagnostic threshold, not proof of constant time. The test is excluded from
default CTest because timing can be noisy on shared machines.

Run it with:

```sh
cmake -S . -B build -DKAIBURR_ENABLE_TIMING_TESTS=ON
cmake --build build --parallel
KAIBURR_TIMING_SCALE=3 build/kaiburr_timing_test
KAIBURR_TIMING_SCALE=3 build/kaiburr_avx2_timing_test
```

Results on 2026-11-26 (13th-generation Intel Core i5, pinned to one performance core,
otherwise idle), with 6,000 samples per class for Kaiburr-1792, 3,000 for Kaiburr-4608,
and 1,500 for Kaiburr-6144. Each entry is the larger `|t|` of two runs:

| Backend and build | Kaiburr-1792 | Kaiburr-4608 | Kaiburr-6144 |
|---|---:|---:|---:|
| Scalar, GCC 15.2, `-O3` | 0.638 | 1.281 | 1.256 |
| Scalar, Clang 21.1.8, `-O3` | 1.650 | 0.716 | 1.152 |
| Scalar, GCC 15.2, `-O3 -flto` | 1.552 | 1.555 | 0.897 |
| AVX2, GCC 15.2, `-O3` | 1.583 | 1.073 | 2.365 |
| AVX2, Clang 21.1.8, `-O3` | 0.378 | 1.826 | 0.661 |
| AVX2, GCC 15.2, `-O3 -flto` | 1.950 | 0.500 | 2.020 |

All values are below 4.5: no valid-versus-implicit-rejection timing difference was
detected for these exact fixtures. As a control, replacing the comparison in
`verify()` by one that exits early gives 10.3 (scalar) and 57.6 (AVX2) for
Kaiburr-1792. Unpinned runs on a busy machine can exceed the threshold without any such
defect, which is why the test is optional.

The measurements use a single key, a single modified bit, and a hot cache. They do not
cover other keys, rejection positions, input-dependent behavior, cold calls,
EVP/provider operations, or hybrid composition.

## Remaining assurance work

- Perform independent constant-time review of the exact production binaries and
  extend timing analysis to EVP/provider and hybrid operations.
- Investigate any future timing-threshold failure rather than averaging it away.
- Extend functional-correctness and CT/SCT proofs to Kaiburr-specific noise,
  rank, serialization, and streamed-matrix changes.
- Evaluate masking separately if physical attacks are in scope.

These results do not, by themselves, make the provider production-approved.
