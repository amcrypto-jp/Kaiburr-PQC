# kaiburr-kem

Experimental Kaiburr-1792, -4608 and -6144 in safe Rust. The crate implements the paper's pure KEM, including canonical public-key validation and implicit rejection. It depends on neither TLS nor OpenSSL. [Kaiburr paper](https://eprint.iacr.org/2026/2730)

```rust
use kaiburr_kem::{EncapsulationKey, ParameterSet};

let suite = ParameterSet::Kaiburr1792;
let identity = suite.generate()?;
let recipient = EncapsulationKey::from_bytes(suite, identity.encapsulation_key().as_bytes())?;
let (ciphertext, sender_secret) = recipient.encapsulate()?;
let receiver_secret = identity.decapsulate(&ciphertext)?;
assert_eq!(*sender_secret, *receiver_secret);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The two parties obtain a 32-byte secret. An application protocol supplies key derivation, context binding and authentication. Correctly sized invalid ciphertexts yield a rejection secret. An incorrect length returns a public error. The workspace runs the paper authors' reference vectors for all three parameter sets. Independent cryptographic and side-channel review remains open.

## Security estimates

The paper estimates the cost of lattice attacks on each parameter set. Table 2 gives classical and quantum Core-SVP bit estimates. Table 3 gives the lowest log₂ attack cost found by the lattice estimator under the MATZOV model. [Kaiburr paper](https://eprint.iacr.org/2026/2730)

| Parameter set | Classical Core-SVP bits | Quantum Core-SVP bits | Lattice estimator, log₂(cost) |
| --- | ---: | ---: | ---: |
| Kaiburr-1792 | 479 | 434 | 467.3 |
| Kaiburr-4608 | 1281 | 1162 | 1268.9 |
| Kaiburr-6144 | 1717 | 1557 | 1694.3 |

Encapsulation draws a 32-byte random input in all three sets. An exhaustive classical search of that input takes at most 2²⁵⁶ trials. The companion OpenSSL provider reports 256 in its conventional `security-bits` field and exposes the lattice estimates separately.
