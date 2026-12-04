// SPDX-License-Identifier: Apache-2.0
//! Kaiburr's uncompressed K-PKE and Fujisaki–Okamoto transform.
//! Length checks on network input precede these internal operations.
use crate::poly::{self, ENCODED, Poly};
use crate::{EncapsulationKey, InvalidEncoding, ParameterSet, Secret};
use sha3::digest::{ExtendableOutput, XofReader};
use sha3::{Digest, Sha3_256, Sha3_512};
use shake::Shake256;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

fn expand(first: &[u8], second: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut hash = Sha3_512::new();
    hash.update(first);
    hash.update(second);
    let mut bytes = Zeroizing::new([0; 64]);
    hash.finalize_into((&mut *bytes).into());
    bytes
}

fn ntt_noise(group: ParameterSet, seed: &[u8]) -> Vec<Poly> {
    (0..group.rank())
        .map(|i| {
            let mut p = Poly::noise(seed, i as u8, group.width());
            p.ntt();
            p
        })
        .collect()
}

fn matrix_row(rho: &[u8], row: usize, vector: &[Poly], transpose: bool) -> Poly {
    let mut out = Poly::zero();
    for (col, entry) in vector.iter().enumerate() {
        let (i, j) = if transpose { (col, row) } else { (row, col) };
        out.add_product(&Poly::matrix_entry(rho, i as u8, j as u8), entry);
    }
    out
}

pub(crate) fn valid_public_key(group: ParameterSet, ek: &[u8]) -> bool {
    ek.len() == group.public_key_len() && poly::canonical(&ek[..group.rank() * ENCODED])
}

/// An expanded secret key and its corresponding encapsulation key.
pub struct DecapsulationKey {
    public: EncapsulationKey,
    s_hat: Vec<Poly>,
    z: Secret,
}

pub(crate) fn generate(group: ParameterSet, d: &[u8; 32], z: Secret) -> DecapsulationKey {
    let rank = group.rank();
    let seeds = expand(d, &[rank as u8]);
    let (rho, sigma) = seeds.split_at(32);
    let s_hat = ntt_noise(group, sigma);
    let mut public = Vec::with_capacity(group.public_key_len());
    for i in 0..rank {
        let mut row = matrix_row(rho, i, &s_hat, false);
        let mut error = Poly::noise(sigma, (rank + i) as u8, group.width());
        error.ntt();
        row.add_assign(&error);
        row.append_encoding(&mut public);
    }
    public.extend_from_slice(rho);
    DecapsulationKey {
        public: EncapsulationKey {
            set: group,
            bytes: public,
        },
        s_hat,
        z,
    }
}

fn encrypt(group: ParameterSet, ek: &[u8], message: &[u8; 32], coins: &[u8]) -> Vec<u8> {
    let rank = group.rank();
    let (encoded_t, rho) = ek.split_at(rank * ENCODED);
    let y = ntt_noise(group, coins);
    let mut ciphertext = Vec::with_capacity(group.ciphertext_len());
    let mut v = Poly::zero();
    for (i, (t, y_i)) in encoded_t.chunks_exact(ENCODED).zip(&y).enumerate() {
        let mut u = matrix_row(rho, i, &y, true);
        u.inverse_ntt();
        u.add_assign(&Poly::noise(coins, (rank + i) as u8, group.width()));
        u.append_encoding(&mut ciphertext);
        v.add_product(&Poly::decode(t), y_i);
    }
    v.inverse_ntt();
    v.add_assign(&Poly::noise(coins, (2 * rank) as u8, group.width()));
    v.add_message(message);
    v.append_encoding(&mut ciphertext);
    ciphertext
}

pub(crate) fn encapsulate(group: ParameterSet, ek: &[u8], message: &[u8; 32]) -> (Vec<u8>, Secret) {
    let key_coins = expand(message, &Sha3_256::digest(ek));
    let ciphertext = encrypt(group, ek, message, &key_coins[32..]);
    let mut shared = Secret::default();
    shared.copy_from_slice(&key_coins[..32]);
    (ciphertext, shared)
}

impl DecapsulationKey {
    /// Returns the public key corresponding to this private key.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.public
    }

    /// Returns a 32-byte secret, with implicit rejection for every invalid ciphertext
    /// of the correct length. A length error is public.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret, InvalidEncoding> {
        let group = self.public.set;
        if ciphertext.len() != group.ciphertext_len() {
            return Err(InvalidEncoding);
        }
        let own_public = self.public.as_bytes();
        let (u, v) = ciphertext.split_at(group.rank() * ENCODED);
        let mut product = Poly::zero();
        for (s, bytes) in self.s_hat.iter().zip(u.chunks_exact(ENCODED)) {
            let mut component = Poly::decode(bytes);
            component.ntt();
            product.add_product(s, &component);
        }
        product.inverse_ntt();
        let mut w = Poly::decode(v);
        w.sub_assign(&product);
        let message = w.message();
        let key_coins = expand(&message[..], &Sha3_256::digest(own_public));
        let check = Zeroizing::new(encrypt(group, own_public, &message, &key_coins[32..]));
        let valid = check.as_slice().ct_eq(ciphertext);

        let mut xof = Shake256::default();
        sha3::digest::Update::update(&mut xof, &self.z[..]);
        sha3::digest::Update::update(&mut xof, ciphertext);
        let mut secret = Secret::default();
        xof.finalize_xof().read(&mut *secret);
        for (byte, real) in secret.iter_mut().zip(key_coins.iter()) {
            byte.conditional_assign(real, valid);
        }
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Sha256;

    fn input(mul: usize, add: usize) -> [u8; 32] {
        std::array::from_fn(|i| (mul * i + add) as u8)
    }

    #[test]
    fn implicit_rejection_hashes_original_ciphertext_encoding() {
        let g = ParameterSet::Kaiburr1792;
        let z = input(3, g.rank() + 96);
        let dk = generate(g, &input(3, g.rank()), Secret::new(z));
        let pk = dk.encapsulation_key().as_bytes();
        let (mut ct, _) = encapsulate(g, pk, &input(7, 1));
        // Both first coefficients decode to zero in Z_q. The byte strings
        // still bind distinct rejection secrets, including the encoding of q.
        ct[1] &= 0xf0;
        let mut rejected = Vec::new();
        for coefficient in [0u16, 3329] {
            ct[0] = coefficient as u8;
            ct[1] = (ct[1] & 0xf0) | (coefficient >> 8) as u8;
            let actual = dk.decapsulate(&ct).unwrap();
            let mut xof = Shake256::default();
            sha3::digest::Update::update(&mut xof, &z);
            sha3::digest::Update::update(&mut xof, &ct);
            let mut expected = [0; 32];
            xof.finalize_xof().read(&mut expected);
            assert_eq!(*actual, expected);
            rejected.push(expected);
        }
        assert_ne!(rejected[0], rejected[1]);
    }

    #[test]
    fn paper_authors_pure_kem_vectors() {
        let expected = [
            "16261e2641d02bb85e6bd409be0d8dd591af3cdb97797b57452ca80cb8d92001",
            "76176dbf72a80a5150e9a0cba50ddac4c224bb90dc205e150575c93f774bb159",
            "0a6bc2669cff0ad9abc073d7d8ce5b7eb64c9ef267f9fe41b467ea9ff6cbd62c",
        ];
        for (g, digest) in [
            ParameterSet::Kaiburr1792,
            ParameterSet::Kaiburr4608,
            ParameterSet::Kaiburr6144,
        ]
        .into_iter()
        .zip(expected)
        {
            let z = input(3, g.rank() + 96);
            let dk = generate(g, &input(3, g.rank()), Secret::new(z));
            let pk = dk.encapsulation_key().as_bytes();
            let (mut ct, ss) = encapsulate(g, pk, &input(7, 1));
            assert_eq!(*ss, *dk.decapsulate(&ct).unwrap());
            ct[17] ^= 1;
            let rejection = dk.decapsulate(&ct).unwrap();
            let mut transcript = pk.to_vec();
            for s in &dk.s_hat {
                s.append_encoding(&mut transcript);
            }
            transcript.extend(pk);
            transcript.extend(Sha3_256::digest(pk));
            transcript.extend(z);
            transcript.extend(ct);
            transcript.extend(&ss[..]);
            transcript.extend(&rejection[..]);
            assert_eq!(
                Sha256::digest(&transcript)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                digest,
                "{g:?}"
            );
        }
    }
}
