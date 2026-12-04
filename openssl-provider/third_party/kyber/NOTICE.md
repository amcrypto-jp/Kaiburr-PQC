# Kyber source provenance

The arithmetic and symmetric code under `src/` is derived from
[pq-crystals/kyber](https://github.com/pq-crystals/kyber), commit
`4768bd37c02f9c40a46cb49d4d1f4d5e612bb882`, which is the exact upstream
commit identified by Section 6 of the Kaiburr paper. The upstream license is
retained in `LICENSE` (CC0 or Apache-2.0).

| Files | Origin |
|---|---|
| `src/ref/`: `fips202.h`, `ntt.c`, `ntt.h`, `reduce.c`, `reduce.h`, `symmetric.h` | upstream `ref/`, unmodified |
| `src/avx2/`: `align.h`, `consts.c`, `fips202.h`, `fips202x4.h`, `fq.inc`, `ntt.h`, `reduce.h`, `rejsample.c`, `rejsample.h`, `shuffle.inc`, `symmetric.h`, and `keccak4x/` | upstream `avx2/`, unmodified |
| `src/ref/`: `poly.c`, `poly.h` | upstream `ref/`, modified |
| `src/ref/matrix.c` | upstream `ref/indcpa.c`, modified |
| `src/avx2/`: `basemul.S`, `consts.h`, `fips202x4.c`, `fq.S`, `invntt.S`, `ntt.S`, `poly.c`, `poly.h`, `shuffle.S` | upstream `avx2/`, modified |
| `src/avx2/matrix.c` | upstream `avx2/indcpa.c`, modified |
| `src/avx2/noise_vec.c` | upstream `avx2/poly.c`, modified |
| `src/common/`: `fips202.c`, `indcpa.c`, `indcpa.h`, `kem.c`, `kem.h`, `polyvec.c`, `polyvec.h`, `symmetric-shake.c`, `verify.c`, `verify.h` | upstream `ref/`, modified |
| `src/common/`: `params.h`, `noise.c`, `noise.h`, `matrix.h`; `src/ref/noise_vec.c` | written for this project, with upstream's macro names |

Modified files start with a notice that identifies the upstream commit and the
local changes. Unmodified files are byte-for-byte identical to upstream.

Local changes implement the paper's three Kaiburr parameter sets, f(t) sampler,
uncompressed ciphertext encoding, and reduced matrix/vector accumulators, and add
streamed matrix generation, caller-provided workspaces, zeroization, and symbol and
CET annotations. The
OpenSSL provider integration and tests are separate from the upstream Kyber
project.

The authors' Kaiburr artifact at
[swechchhaad/kaiburr-c](https://github.com/swechchhaad/kaiburr-c), commit
`21c01b890c346301d7cfc4265274d361890626ce`, is not vendored because that repository
contains no software license grant. `docs/OPTIMIZATION-LICENSE.md` documents how it
was used and the source-selection decision.

## Upstream maintenance

Since commit `a4b5ce551dc9558522dee8b3c59660970738b868` (2026-07-28), the
upstream README states: "We no longer actively maintain this software, at least
not to the extent that would be necessary to recommend it for production use."
Fixes therefore cannot be expected from upstream, and this project tracks them
itself.

The two code changes made upstream after the pinned commit, up to
`3edd5af5991927164edd4aacebfcbee00b8064e7` (checked on 2026-11-27), are
accounted for:

- `7dff53d1f74819b294ebfe2963e3a56b00691394` adds a compiler barrier to
  `cmov_int16()`; `src/common/verify.c` already has one.
- `3edd5af5991927164edd4aacebfcbee00b8064e7` widens two constants in
  `barrett_reduce()` for platforms whose `int` is narrower than 32 bits. Every
  platform this provider has been tested on has a 32-bit `int`, so
  `src/ref/reduce.c` stays identical to the pinned commit.

## Keccak binary-distribution notice

Keccak's additional public-domain provenance is documented in comments in
`fips202.c`. The full Keccak implementer public-domain waiver and Brian Gladman
copyright, license conditions, and disclaimer are retained in `KECCAK-LICENSE.txt`
and must be included with binary distributions.
