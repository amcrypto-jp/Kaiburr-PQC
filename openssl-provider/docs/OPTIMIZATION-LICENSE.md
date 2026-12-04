# Source code origin: licensing decision

## Decision

Both arithmetic backends are derived from the **upstream CRYSTALS-Kyber
implementation**, not copied from the Kaiburr authors' C or Jasmin forks.

The accepted source is:

```text
Repository: https://github.com/pq-crystals/kyber
Commit:     4768bd37c02f9c40a46cb49d4d1f4d5e612bb882
License:    CC0 OR Apache-2.0, at the recipient's option
```

This is the exact upstream commit identified by the Kaiburr paper. Its `ref/`
and `avx2/` implementations are covered by the repository license. Keccak and
AES code also carries public-domain provenance in the relevant source comments.

For this provider, the Apache-2.0 option is selected for consistency with the
provider code. The upstream license and provenance are retained in
`third_party/kyber/`.

The Kaiburr-specific changes are written for this project from the algorithms in
the paper. `third_party/kyber/NOTICE.md` lists the origin of every file.

## How the authors' repositories were used

The authors' C fork supplies the reference outputs for known-answer digests,
random ciphertexts and modified ciphertexts. The source-overlap review
involved direct inspection of the fork, this provider and the pinned upstream
Kyber tree.

The comparison looks for sequences of 14 tokens, ignoring comments and white
space, that occur in the authors' `ref/` and `avx2/` directories but not in
upstream. The matches consist of upstream code that becomes adjacent when
the same upstream functions (compression and CBD sampling) are deleted, of the call
to `poly_reduce()` that Section 6.1 of the paper prescribes after each accumulated
product, and of one generic loop header. The only names that the two trees share and
upstream lacks are the header name `noise` and the `.note.GNU-stack` section.

## Repositories not accepted as source inputs

The following trees were checked and have no usable repository license grant
for the intended reuse:

| Repository | Commit | Observed state |
|---|---|---|
| `swechchhaad/kaiburr-c` | `21c01b890c346301d7cfc4265274d361890626ce` | No top-level license file |
| `swechchhaad/kaiburr-jasmin` | `78a648ca1bb01857c7631f741825f6b38a884028` | No license files in the tracked tree |
| `formosa-crypto/formosa-mlkem` | `d1e64d5fee2157b47e5030c4f0bdc07bb36a7bde` | No license grant found in the tracked tree |

Upstream Kyber's license MUST NOT silently be assumed to cover the Kaiburr
authors' modifications. Similarly, licenses in Jasmin, Keccak, or other
submodules do not automatically license the Kaiburr-specific files.

The project uses public algorithm descriptions, protocol facts, and locally
observed interoperability results without treating those facts as a source-code
license. No author source files, binaries, generated assembly, patches, or other
artifacts from these repositories will be redistributed without separate
permission. Repository commits and review observations are recorded so the
source-selection decision is reproducible; the Formosa tree above was reviewed
on 2026-11-23.

## Consequences

1. Only Kyber sources from the accepted commit are imported, retaining copyright,
   license, and public-domain notices.
2. Changes for `k = 7,18,24`, `f(4),f(6),f(8)`, full 12-bit ciphertext
   serialization, large-rank accumulator reduction, streamed matrix generation,
   caller-provided workspaces, and standard-order ciphertext packing are written
   locally. Upstream's macro and
   function names are kept, so that the changes remain visible in a diff.
3. Both backends are cross-checked with each other and with the external oracles.
4. Every imported file is recorded in `third_party/kyber/NOTICE.md`.

No Kaiburr C/Jasmin source file, assembly file, generated assembly, or derived
patch will be copied into this repository under the current license state.

## Optional future shortcut

Direct use of the authors' optimized code may be reconsidered only after an
explicit written license grant from the relevant copyright holders. The grant
must identify the repository, exact commit/files, and permitted redistribution
and modification terms. It should be committed alongside the corresponding
source provenance.

Until then, lack of permission to copy their optimized code is **not** a
blocker: the upstream Kyber AVX2 path above is licensed and sufficient for an
optimized implementation.

This is an engineering source-provenance decision, not a legal opinion.

## Distribution requirements

Binary installations and release archives include the Apache-2.0 text, the
upstream Kyber license, this provenance notice, and `KECCAK-LICENSE.txt` with the
complete Keccak implementer waiver and Brian Gladman copyright/conditions/
disclaimer. Modified upstream source files carry a short derivation notice
identifying the upstream commit and local Kaiburr changes. The CMake install
rule includes these notices alongside the provider and documentation.
