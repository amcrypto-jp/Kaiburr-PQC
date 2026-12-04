# Kaiburr–X25519 Hybrid for TLS 1.3 — Draft 01

Status: **experimental specification, wire version `Draft01`**

Protocol family: `KaiburrHybridTLS13-Draft01`

This document fixes the component algorithms, encodings, ordering, shared-secret
construction, version identifiers, and failure behavior for a Kaiburr–X25519
hybrid. It does not define a general-purpose combiner for protocols other than
TLS 1.3. The construction follows the hybrid framework in RFC 9954 and the
X25519MLKEM768 wire order and concatenation model in RFC 10024, substituting
explicitly versioned Kaiburr suites for ML-KEM.

**Implementation status:** implemented as experimental provider groups with
deterministic hybrid KATs and TLS 1.3 interoperability tests. These groups are
not standardized and MUST NOT be treated as production-approved without the
additional review and assurance evidence in Section 8.

## 1. Version and algorithm binding

Draft01 binds the protocol to:

- X25519 as specified by RFC 7748, including its input decoding rules;
- TLS 1.3 as specified by RFC 9846, including Sections 4.3.8.2 and 7.4.2 and
  the mandatory X25519 all-zero shared-secret check;
- Kaiburr as described in IACR 2026/2730, with the existing provider's raw
  public-key, private-key, ciphertext, and shared-secret encodings;
- the TLS 1.3 hybrid framework in RFC 9954;
- the X25519MLKEM768 component ordering and shared-secret model in RFC 10024,
  Sections 4.1 through 4.3.

The bound Kaiburr paper is <https://eprint.iacr.org/2026/2730> and has SHA-256:

```text
77748f235d5a548ece6cae88cc24416de8573de2464772a1d70751303987a8de
```

The external interoperability artifact is `swechchhaad/kaiburr-c` commit
`21c01b890c346301d7cfc4265274d361890626ce`.

Kaiburr is not standardized. Neither the protocol family nor any suite below is
an IETF, IANA, NIST, or FIPS assignment.

## 2. Suite registry

The following names are exact and case-sensitive.

| Suite / TLS group name | Kaiburr component | Private-use group ID | OpenSSL security bits |
|---|---|---:|---:|
| `Kaiburr1792X25519Draft01` | Kaiburr-1792 | `0xFEB3` | 256 |
| `Kaiburr4608X25519Draft01` | Kaiburr-4608 | `0xFEB4` | 256 |
| `Kaiburr6144X25519Draft01` | Kaiburr-6144 | `0xFEB5` | 256 |

The IDs are in the TLS private-use range. They are not registry assignments, and
nothing prevents other experiments from using the same values: endpoints MUST
ensure that no other group with these IDs is enabled. The pure Kaiburr groups
`0xFEB0` through `0xFEB2` are separate, non-hybrid benchmark groups.

These suites require explicit opt-in with `enable-hybrid=1`. For local EVP
and TLS group selection, the provider uses the Kaiburr component's 256-bit
rating. This makes the suites eligible through OpenSSL security level 5.
The paper's per-set Core-SVP estimates describe the Kaiburr lattice component.
[Security estimates and EVP parameters](../README.md#paper-analysis-and-implemented-parameters)

Each component contributes a 32-byte secret. Section 4.3 supplies the resulting
64-byte concatenation to the transcript-bound TLS 1.3 key schedule. The
security argument in Section 9 depends on that construction and its assumptions.

Suites are TLS 1.3 only. The OpenSSL capability mapping SHALL set both minimum
and maximum TLS version to TLS 1.3 (`0x0304`), set minimum and maximum DTLS
version to `-1`, use `tls-group-is-kem = 1`, and use the same group and keymgmt
algorithm name. Enabling another protocol version is an
interoperability-affecting change subject to Section 7.

## 3. Cryptographic operations

For a selected Kaiburr variant `K`, define:

- `K.KeyGen() -> (ek, dk)`;
- `K.Encaps(ek) -> (c, kss)`, where `kss` is 32 bytes;
- `K.Decaps(dk, c) -> kss`;
- `X25519.KeyGen() -> (xsk, xpk)`;
- `X25519(xsk, peer_xpk) -> xss`, where `xss` is 32 bytes.

Client hybrid key generation independently generates a fresh Kaiburr keypair and
a fresh X25519 keypair. Server hybrid encapsulation independently generates:

1. a Kaiburr encapsulation using fresh encapsulation randomness; and
2. a fresh ephemeral X25519 keypair and the X25519 shared secret.

The client decapsulates the Kaiburr ciphertext with its Kaiburr private key and
derives X25519 using its X25519 private key and the server's public share.

Randomness for the two components MUST be independently generated. A Kaiburr
encapsulation input, X25519 scalar, or key-generation seed MUST NOT be reused
across components, suites, handshakes, or component key-generation calls.
Component public shares MUST NOT be reused across different suite names in
Draft01. Reuse of the same component share in another `KeyShareEntry` is outside
this draft.

Deterministic `seed` and `ikmE` hooks may be used for component and hybrid KATs,
but MUST NOT be used by production hybrid operations. Hybrid vectors MUST
include every deterministic component input so they exercise the actual hybrid
composition rather than only its individual algorithms.

### 3.1 Provider raw key and KAT formats

These experimental provider formats are distinct from the TLS wire protocol:

```text
public  = kaiburr_ek || x25519_public
private = kaiburr_dk || x25519_private
seed    = kaiburr_d || kaiburr_z || x25519_private
ikmE    = kaiburr_encapsulation_input || x25519_server_private
```

Here `kaiburr_ek` is the raw encapsulation key contained in the Kaiburr
keypair. `seed` is 96 bytes and `ikmE` is 64 bytes. The private encoding is the Kaiburr
expanded private-key length plus 32 bytes. An implementation may keep a
generated X25519 private key opaque. For an explicitly seeded key with seed
retention enabled, this provider keeps the 64 Kaiburr seed bytes. Both combined
private formats obtain the scalar from the originating X25519 implementation
at export time. A backend may normalize the scalar's masked bits. Bulk export
uses the same scalar bytes in both formats so they can be imported together.
Raw private and seed formats do not
define ASN.1, PEM, DER, or long-term interoperability formats.

## 4. Wire encoding

All encodings are fixed-length concatenations without length prefixes. The
suite's group ID completely determines every component length.

The normative ordered pair for every wire and shared-secret operation is
`(Kaiburr-K, X25519)`, and the suite names list the components in that order, as
Section 3.2 of RFC 9954 requires. The wire order is the one of X25519MLKEM768,
whose name is an acknowledged exception to that rule (RFC 10024, Section 4.1).
Implementations MUST NOT independently reverse only one share or the secret.

### 4.1 Client `key_exchange`

```text
client_share = kaiburr_ek || x25519_client_public
```

- bytes `0 .. K.pk_len-1`: raw Kaiburr encapsulation key `ek`;
- bytes `K.pk_len .. K.pk_len+31`: 32-byte X25519 public share.

### 4.2 Server `key_exchange`

```text
server_share = kaiburr_ciphertext || x25519_server_public
```

- bytes `0 .. K.ct_len-1`: raw Kaiburr ciphertext;
- bytes `K.ct_len .. K.ct_len+31`: 32-byte X25519 public share.

### 4.3 TLS shared secret

```text
hybrid_shared_secret = kaiburr_shared_secret || x25519_shared_secret
```

- bytes `0..31`: Kaiburr shared secret;
- bytes `32..63`: X25519 shared secret.

The resulting 64-byte value is supplied to the TLS 1.3 key schedule in place of
the usual (EC)DHE shared secret. There is no additional hybrid-specific hash or
length prefix in Draft01. This construction relies on the TLS 1.3 transcript
and key schedule; the raw concatenation MUST NOT be treated as a standalone
combiner for another protocol.

### 4.4 Exact sizes

| Suite | Client share | Server share | TLS shared secret |
|---|---:|---:|---:|
| `Kaiburr1792X25519Draft01` | 2,752 B | 3,104 B | 64 B |
| `Kaiburr4608X25519Draft01` | 6,976 B | 7,328 B | 64 B |
| `Kaiburr6144X25519Draft01` | 9,280 B | 9,632 B | 64 B |

All values fit within the TLS `KeyShareEntry.key_exchange` limit.

## 5. Validation and failure behavior

Implementations MUST check the complete share length before reading any
component. A recipient MUST NOT attempt decapsulation or X25519 derivation on a
truncated or oversized share.

The server MUST reject a non-canonical Kaiburr public-key encoding. Only bytes
`0 .. 384*k-1` of `ek` are checked as `ByteEncode12(t_hat)`: every unsigned
12-bit field MUST be less than 3329. These polynomial-vector lengths are 2,688,
6,912, and 9,216 bytes for `k = 7,18,24`. The final 32 bytes
`384*k .. 384*k+31` are unrestricted `rho` and MUST NOT be included in the
canonicality check. This does not change Kaiburr implicit-rejection behavior for
correctly sized ciphertexts.

An incorrect share length, a non-canonical Kaiburr client public key, or an
all-zero X25519 shared secret MUST abort the handshake. X25519 input decoding
MUST follow RFC 7748, including masking the high bit of the final byte and
accepting non-canonical field encodings as required there. There is no
additional canonical-point or curve-membership rejection rule. The provider
checks the derived result for zero even if its X25519 backend reports success.

A correctly sized Kaiburr ciphertext does not by itself produce a decapsulation
error: normal and modified ciphertexts return a real or implicit-rejection
secret as defined by Kaiburr. Other provider, RNG, allocation, or internal
cryptographic failures abort the handshake. On failure, temporary private
keys, component shared secrets, and any partially constructed hybrid secret
MUST be cleansed. No partial shared secret may be released.

A TLS implementation with access to the failure cause should distinguish an
invalid peer share (`illegal_parameter`, as in RFC 9846 and RFC 10024) from a
local failure (`internal_error`). The OpenSSL provider API returns operation
success or failure, not a TLS alert. In [OpenSSL 3.5.5's generic KEM path](https://github.com/openssl/openssl/blob/openssl-3.5.5/ssl/s3_lib.c#L5473-L5542),
an encapsulation failure after setup emits `illegal_parameter` and a
decapsulation failure emits `internal_error`. The TLS tests verify this
mapping by injecting a successful-but-all-zero X25519 result on each side.
Other failure stages or libssl versions can map to different alerts.

## 6. Negotiation and downgrade policy

A suite identifier binds the exact algorithm versions, parameter set, component
order, encodings, and shared-secret construction in this document.

An implementation requiring a hybrid MUST NOT silently fall back to pure
Kaiburr, X25519-only, or another hybrid suite. Fallback to classical,
standardized ML-KEM, or another group is an application policy decision and is
outside this specification.

Authentication is unchanged. This draft addresses handshake confidentiality
only; it does not provide post-quantum certificates or signatures.

## 7. Versioning rules

A new suite name and a new group ID are REQUIRED for any change to:

- a component algorithm or Kaiburr parameter set;
- the Kaiburr paper/encoding version;
- component ordering;
- public-share or ciphertext encoding;
- shared-secret ordering, length, or combiner;
- negotiation or validation rules that affect interoperability.

Editorial changes that do not affect wire behavior may retain `Draft01`, with
the document revision recorded in Git. `Draft02` MUST NOT reuse `0xFEB3` through
`0xFEB5` or reinterpret them.

## 8. Required production evidence

Experimental provider groups exist for interoperability testing. Before
production deployment, an implementation MUST provide:

1. component KATs for all three Kaiburr variants and RFC 7748 X25519 vectors;
2. deterministic hybrid vectors for all suites covering client share, server
   share, and the exact 64-byte shared secret;
3. valid TLS 1.3 client/server handshakes and application data for every suite;
4. tests for every length, canonicality, X25519 all-zero, RNG-failure, and
   cleanup path specified above;
5. sanitizer and side-channel regression testing;
6. an independent protocol and implementation review.

The pure Kaiburr KATs remain component KATs and do not, by themselves, validate
the hybrid construction.

### 8.1 Draft01 deterministic hybrid vectors

For each suite, let `k` be the Kaiburr module rank. All arithmetic below is
modulo 256:

```text
seed[i]      = 3*i + k          for i = 0..63
seed[64+i]   = 11*i + 17        for i = 0..31
ikmE[i]      = 7*i + 1          for i = 0..31
ikmE[32+i]   = 13*i + 19        for i = 0..31
```

The expected SHA-256 digests of the complete encoded values are:

| Suite | Client share SHA-256 | Server share SHA-256 | Shared secret SHA-256 |
|---|---|---|---|
| Kaiburr1792X25519Draft01 | `4a4817fc15635a7ed6cbe3ed2c122b33f6fbd90b864dc43a1b0bd7aee3549ec6` | `2190fe6c62f1535096789b80fe13a4f51f2a29548b5d0a0b80e127279b529453` | `9b036ef359c8416aa1ff1658023b48232ae850b50c00f66dbbfbf0482dbdf550` |
| Kaiburr4608X25519Draft01 | `0a0fc5a893fa334bd1533f32331ce6b65ef1de19190f8778958dbe0055eece7c` | `5ff746e6038d29cffa771244edd531613aa20a55595d7d5dee67b948c3ec4894` | `7ea6e82ca3fd0bd372d381a4978b1ede8e9aae2ffd14e77e9aeb50bbd27f1ac0` |
| Kaiburr6144X25519Draft01 | `d6b0a48816399b29af936a9a16a0ef96701e6b94c1407327836d240d8ae8d710` | `c4df683707a80edd91f4b5aff750948a87377963b8ed669726dd9934a2596ef8` | `446cf212acff3b50cd3363ae45e45cbb87e3f7f7bcb7abeff0ebbbff76f577e7` |

To exercise implicit rejection, flip bit 0 of Kaiburr ciphertext byte 17
(zero-based), leaving the X25519 share unchanged. The expected secret is
`SHAKE256(z || modified_kaiburr_ct, 32) || x25519_ss`.

| Suite | SHA-256 of 64-byte rejection secret |
|---|---|
| Kaiburr1792X25519Draft01 | `50c9a9037a97f0ede14aaf39664d316e6491819fab38d68821405cd4d00a4683` |
| Kaiburr4608X25519Draft01 | `225a3d91eca5739240428b17511f90e2fdec3cd49ff49d862f768d5438b24075` |
| Kaiburr6144X25519Draft01 | `c9a5595f441f41cdb8e20fd3d4bb9df128cb279ef8006b0deb2f39e2e28079c1` |

`tests/hybrid_test.c` checks the valid vectors using Kaiburr reference operations
and OpenSSL X25519 and verifies the exact rejection secret. These are public
test inputs. Normal encapsulation and key generation MUST use fresh randomness.
The suite name and group ID are not inputs to any of these values.

### 8.2 Cross-implementation evidence

`tests/independent_hybrid.py` reproduces the vectors using the independent ACC
Python Kaiburr model and a separate composition implementation. Python
`cryptography` uses an OpenSSL X25519 backend, so this is not an independent
X25519 implementation. The script can run without the Kaiburr provider or
compare its outputs with the provider byte for byte. See `VALIDATION.md` for
pinned inputs and reproduction commands.

Runtime provider self-tests check valid and rejected operations for pure Kaiburr
and for hybrids when enabled. A separate test-only provider validates RNG/X25519 failure
cleanup. These tests do not replace the production assurance requirements.

## 9. Security considerations

The intended property is confidentiality as long as at least one component and
the TLS key schedule remain secure. X25519 protects against a future Kaiburr
implementation or cryptanalytic failure against classical attackers; it does
not provide post-quantum security. Kaiburr supplies the experimental
post-quantum component.

The security analysis of RFC 9954 and RFC 10024 is relevant but does not
automatically constitute a proof for this new protocol or its implementation.
The same RNG-health concern described by RFC 10024 applies: correlated or weak
randomness across both components can undermine the intended hedging property.

Independent cryptographic review is required before production deployment.

## References

- RFC 7748, *Elliptic Curves for Security*: https://www.rfc-editor.org/rfc/rfc7748
- RFC 9846, *The Transport Layer Security (TLS) Protocol Version 1.3*:
  https://www.rfc-editor.org/rfc/rfc9846
- RFC 9954, *Hybrid Key Exchange in TLS 1.3*: https://www.rfc-editor.org/rfc/rfc9954
- RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms
  for TLS 1.3*: https://www.rfc-editor.org/rfc/rfc10024
- Kaiburr artifacts: https://github.com/cryptojedi/kaiburr at commit
  `08543c79ca61dc2d38c7530dd03756898895f759`, which pins `swechchhaad/kaiburr-c`
  at `21c01b890c346301d7cfc4265274d361890626ce`
