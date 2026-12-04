# Kaiburr-1792 and X25519 recipient for age v1

Experimental wire profile, revision 1. It transports one 16-byte age file key to one recipient using Kaiburr-1792 and X25519. The literal ASCII stanza tag below identifies the suite, encoding revision, combiner and wrapping cipher. Peers compare the literal tag bytes locally. A future incompatible change requires a distinct tag and key-format identifier.

```text
amcrypto.jp/age/kaiburr-1792-x25519-v1
```

## Keys

All lengths below are in octets. Concatenation uses the order shown. Generate each secret input from a cryptographic random generator. Uppercase and lowercase text encodings below use age's Bech32 convention with its original checksum and canonical zero padding. [age format](https://c2sp.org/age) · [age plugin protocol](https://c2sp.org/age-plugin)

| Object | Raw encoding | Text encoding |
| --- | --- | --- |
| Recipient | `01 || kem_pk[2720] || x_pk[32]` | Lowercase, HRP `age1kaiburr` |
| Identity | `01 || d[32] || z[32] || x_scalar[32]` | Uppercase, HRP `AGE-PLUGIN-KAIBURR-` |

`01` is the single octet 0x01. Generate 96 independent uniform secret bytes for the identity. Run Kaiburr-1792 key generation with `d || z`. Compute `x_pk = X25519(x_scalar, 9)`, using RFC 7748 scalar clamping. Retain the original scalar input in the identity. The saved identity suffices to reconstruct the complete recipient. [Kaiburr paper](https://eprint.iacr.org/2026/2730) · [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)

Check the version, exact lengths and the canonical Kaiburr public coefficients, each in 0 through 3328. For this file format, require the numerical little-endian encoding of each X25519 public coordinate to be strictly less than 2²⁵⁵ − 19, including the ephemeral coordinate. Abort an operation that produces an all-zero DH result. These rules make the public key bytes hashed by sender and recipient unambiguous.

## Wrapping

1. Draw fresh independent uniform `m[32]` and `e[32]` for **each stanza and each file key**, including two stanzas addressed to the same recipient.
2. Run pure Kaiburr-1792 encapsulation with `kem_pk` and input randomness `m` to obtain `C[3072]` and `K[32]`. Compute `E = X25519(e, 9)` and `X = X25519(e, x_pk)`, each 32 bytes.
3. Compute the 32-byte wrapping key using the expression below. `tag` is exactly the ASCII string at the top of this document, without a terminating NUL or newline. Every preceding field has a fixed length. The two ciphertexts and both public keys enter the combiner in their original wire encodings. This instantiates the input pattern in NIST SP 800-227 §4.6.3. [NIST SP 800-227](https://doi.org/10.6028/NIST.SP.800-227)
4. Seal the age file key with ChaCha20-Poly1305 using this one-time wrapping key, twelve zero nonce bytes and empty associated data. Let `W[32]` be the 16-byte ciphertext followed by the 16-byte authentication tag. [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)

```text
wrapping_key = SHA3-256(K || X || C || E || kem_pk || x_pk || tag)
stanza_body  = C || E || W
```

Emit one age stanza with the specified tag, zero arguments and exactly 3,136 binary body bytes. The age host applies the standard unpadded Base64 encoding and line wrapping. The body carries no static recipient identifier. The identity and recipient encodings are specific to this profile. The TLS Draft01 groups have a separate key schedule.

## Unwrapping and recipient policy

Ignore unknown stanza types. For this tag, require zero arguments and an exact body length before secret operations. Regenerate the two recipient public keys from the identity, check the ephemeral encoding and DH contribution, and decapsulate the original `C` with pure Kaiburr. Correctly sized invalid Kaiburr ciphertexts follow implicit rejection. Recompute the wrapping key and authenticate `W`. Return the 16-byte file key only on successful authentication. An authentication failure can indicate another recipient of the same type, so continue trying other stanzas and identities. The host authenticates the full age header and payload.

The plugin requests the age `postquantum` label when wrapping. A compatible age host enforces equal label sets across recipients of the same age file. Each recipient can recover that file independently. SOPS can in turn wrap its own data key separately for each listed master key. The operator controls all recovery paths in the SOPS policy. [age labels](https://c2sp.org/age-plugin) · [SOPS key groups](https://getsops.io/docs/#key-groups)

## Reference vector

The following deterministic inputs exist for reproducibility. Each range denotes consecutive octet values, including both endpoints.

| Input | Hexadecimal octets |
| --- | --- |
| Identity bytes after 0x01 | `00..5f` |
| Kaiburr encapsulation input `m` | `60..7f` |
| Ephemeral scalar input `e` | `80..9f` |
| age file key | `a0..af` |

| Full binary output | Bytes | SHA-256 |
| --- | ---: | --- |
| [Recipient including version](interop/vectors/recipient.bin) | 2,753 | `f52f2077f5ec49434dddbdcab73aa2ceeaf15167e55c37ef4c54621cfed0264c` |
| [Decoded stanza body](interop/vectors/stanza-body.bin) | 3,136 | `e27870ae6dff8326841f512b70a546ecd6657107a52780b5be0ef885508b16bf` |

The [fixture identity](interop/vectors/identity.txt) is public. Rust and OpenSSL each produce both binary outputs and recover the same file key.

The Kaiburr-1792 component has estimated Core-SVP costs of 479 classical bits and 434 quantum bits. The recipient wraps the 128-bit symmetric file key specified by age v1. That key length bounds the confidentiality of the encrypted file. The file recipient, Kaiburr's security assumptions and the implementations require independent review before production use. [Kaiburr security estimates](../kaiburr-kem/README.md#security-estimates) · [age file format](https://c2sp.org/age)
