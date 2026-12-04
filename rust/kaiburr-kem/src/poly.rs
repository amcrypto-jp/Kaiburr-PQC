// SPDX-License-Identifier: Apache-2.0
//! Scalar arithmetic in Z_3329[X]/(X^256 + 1), in the ordinary residue representation.
use sha3::digest::{ExtendableOutput, Update, XofReader};
use shake::{Shake128, Shake256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const Q: u16 = 3329;
const N: usize = 256;
pub(crate) const ENCODED: usize = 384;

const fn mul(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % Q as u32) as u16
}

fn add(a: u16, b: u16) -> u16 {
    (a + b) % Q
}

fn sub(a: u16, b: u16) -> u16 {
    (a + Q - b) % Q
}

// ZETAS[i] = 17^BitRev7(i). Keeping these in normal form also makes the
// NTT product and inverse independent of a Montgomery representation.
const ZETAS: [u16; 128] = {
    let mut table = [0; 128];
    let mut power = 1;
    let mut i = 0u8;
    while i < 128 {
        table[(i.reverse_bits() >> 1) as usize] = power;
        power = mul(power, 17);
        i += 1;
    }
    table
};

const GAMMAS: [u16; 128] = {
    let mut table = [0; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = mul(17, mul(ZETAS[i], ZETAS[i]));
        i += 1;
    }
    table
};

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Poly([u16; N]);

fn unpack(pair: &[u8]) -> [u16; 2] {
    [
        u16::from(pair[0]) | (u16::from(pair[1] & 15) << 8),
        u16::from(pair[1] >> 4) | (u16::from(pair[2]) << 4),
    ]
}

pub(crate) fn canonical(bytes: &[u8]) -> bool {
    bytes
        .chunks_exact(3)
        .all(|pair| unpack(pair).into_iter().all(|v| v < Q))
}

impl Poly {
    pub(crate) fn zero() -> Self {
        Self([0; N])
    }

    pub(crate) fn decode(bytes: &[u8]) -> Self {
        debug_assert_eq!(bytes.len(), ENCODED);
        let mut p = Self::zero();
        for (out, pair) in p.0.chunks_exact_mut(2).zip(bytes.chunks_exact(3)) {
            let [a, b] = unpack(pair);
            out.copy_from_slice(&[a % Q, b % Q]);
        }
        p
    }

    pub(crate) fn append_encoding(&self, out: &mut Vec<u8>) {
        for pair in self.0.chunks_exact(2) {
            let (a, b) = (pair[0], pair[1]);
            out.extend_from_slice(&[a as u8, ((a >> 8) | (b << 4)) as u8, (b >> 4) as u8]);
        }
    }

    pub(crate) fn add_assign(&mut self, other: &Self) {
        for (x, y) in self.0.iter_mut().zip(&other.0) {
            *x = add(*x, *y);
        }
    }

    pub(crate) fn sub_assign(&mut self, other: &Self) {
        for (x, y) in self.0.iter_mut().zip(&other.0) {
            *x = sub(*x, *y);
        }
    }

    pub(crate) fn ntt(&mut self) {
        let mut index = 1;
        for len in [128, 64, 32, 16, 8, 4, 2] {
            for block in self.0.chunks_exact_mut(2 * len) {
                let zeta = ZETAS[index];
                index += 1;
                let (lo, hi) = block.split_at_mut(len);
                for (a, b) in lo.iter_mut().zip(hi) {
                    let t = mul(zeta, *b);
                    *b = sub(*a, t);
                    *a = add(*a, t);
                }
            }
        }
    }

    pub(crate) fn inverse_ntt(&mut self) {
        let mut index = 127;
        for len in [2, 4, 8, 16, 32, 64, 128] {
            for block in self.0.chunks_exact_mut(2 * len) {
                let zeta = ZETAS[index];
                index -= 1;
                let (lo, hi) = block.split_at_mut(len);
                for (a, b) in lo.iter_mut().zip(hi) {
                    let t = *a;
                    *a = add(t, *b);
                    *b = mul(zeta, sub(*b, t));
                }
            }
        }
        for x in &mut self.0 {
            *x = mul(*x, 3303); // 128^-1 mod q
        }
    }

    // Accumulate a*b in the 128 quadratic factors X^2 - gamma_i of the NTT.
    pub(crate) fn add_product(&mut self, a: &Self, b: &Self) {
        for (i, c) in self.0.chunks_exact_mut(2).enumerate() {
            let (a0, a1) = (a.0[2 * i], a.0[2 * i + 1]);
            let (b0, b1) = (b.0[2 * i], b.0[2 * i + 1]);
            c[0] = add(c[0], add(mul(a0, b0), mul(GAMMAS[i], mul(a1, b1))));
            c[1] = add(c[1], add(mul(a0, b1), mul(a1, b0)));
        }
    }

    pub(crate) fn matrix_entry(rho: &[u8], row: u8, col: u8) -> Self {
        let mut xof = Shake128::default();
        xof.update(rho);
        xof.update(&[col, row]);
        let mut reader = xof.finalize_xof();
        let mut p = Self::zero();
        let mut count = 0;
        // Rejection sampling depends exclusively on the public matrix seed.
        loop {
            let mut block = [0; 168];
            reader.read(&mut block);
            for pair in block.chunks_exact(3) {
                for value in unpack(pair) {
                    if value < Q {
                        p.0[count] = value;
                        count += 1;
                        if count == N {
                            return p;
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn noise(seed: &[u8], nonce: u8, width: u8) -> Self {
        let mut xof = Shake256::default();
        xof.update(seed);
        xof.update(&[nonce]);
        // One zero padding byte lets the last field use the same two-byte window.
        let mut stream = Zeroizing::new([0u8; 257]);
        xof.finalize_xof()
            .read(&mut stream[..32 * usize::from(width)]);
        let mask = (1u16 << width) - 1;
        let low = mask >> 1;
        let mut p = Self::zero();
        for (i, coeff) in p.0.iter_mut().enumerate() {
            let bit = i * usize::from(width);
            let byte = bit / 8;
            let window = u16::from_le_bytes([stream[byte], stream[byte + 1]]);
            let field = (window >> (bit % 8)) & mask;
            // Paper algorithm 1. A carry through all lower bits yields their product.
            let all = ((field & low) + 1) >> (width - 1);
            let magnitude = 1 - (field & 1) + 2 * all;
            let sign = 2 * i32::from(field >> (width - 1)) - 1;
            *coeff = ((i32::from(Q) + sign * i32::from(magnitude)) as u16) % Q;
        }
        p
    }

    pub(crate) fn add_message(&mut self, message: &[u8; 32]) {
        for (i, x) in self.0.iter_mut().enumerate() {
            let bit = u16::from((message[i / 8] >> (i % 8)) & 1);
            *x = add(*x, 1665 * bit);
        }
    }

    pub(crate) fn message(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0; 32]);
        for (i, x) in self.0.iter().enumerate() {
            // Decode one precisely on the inclusive interval [833, 2496].
            let bit = ((2 * *x + Q / 2) / Q) & 1;
            out[i / 8] |= (bit as u8) << (i % 8);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_decision_interval() {
        for base in (0..Q).step_by(N) {
            let p = Poly(std::array::from_fn(|i| (base + i as u16) % Q));
            let m = p.message();
            for (i, &x) in p.0.iter().enumerate() {
                assert_eq!(
                    (m[i / 8] >> (i % 8)) & 1,
                    u8::from((833..=2496).contains(&x))
                );
            }
        }
    }
}
