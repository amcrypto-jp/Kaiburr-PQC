// SPDX-License-Identifier: Apache-2.0
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod kem;
mod poly;

pub use kem::DecapsulationKey;
use std::ops::{Deref, DerefMut};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A 32-byte secret erased on drop. Formatting is deliberately unavailable.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
pub struct Secret([u8; 32]);

impl Secret {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl Deref for Secret {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Secret {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Kaiburr parameter sets from the paper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParameterSet {
    Kaiburr1792,
    Kaiburr4608,
    Kaiburr6144,
}

impl ParameterSet {
    /// Module rank.
    pub const fn rank(self) -> usize {
        match self {
            Self::Kaiburr1792 => 7,
            Self::Kaiburr4608 => 18,
            Self::Kaiburr6144 => 24,
        }
    }

    const fn width(self) -> u8 {
        match self {
            Self::Kaiburr1792 => 4,
            Self::Kaiburr4608 => 6,
            Self::Kaiburr6144 => 8,
        }
    }

    /// Length of the raw encapsulation key in bytes.
    pub const fn public_key_len(self) -> usize {
        self.rank() * poly::ENCODED + 32
    }

    /// Length of the raw ciphertext in bytes.
    pub const fn ciphertext_len(self) -> usize {
        (self.rank() + 1) * poly::ENCODED
    }

    /// Generate a new key using the operating system CSPRNG.
    pub fn generate(self) -> Result<DecapsulationKey, getrandom::Error> {
        let mut d = Secret::default();
        let mut z = Secret::default();
        getrandom::fill(&mut *d)?;
        getrandom::fill(&mut *z)?;
        Ok(self.key_from_seeds(&d, z))
    }

    /// Expand a saved key or deterministic test vector. Fresh d and z must be
    /// independent, uniformly random, secret 32-byte strings.
    pub fn key_from_seeds(self, d: &[u8; 32], z: Secret) -> DecapsulationKey {
        kem::generate(self, d, z)
    }
}

/// The public-key encoding or ciphertext length is invalid.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidEncoding;

impl std::fmt::Display for InvalidEncoding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid Kaiburr encoding")
    }
}

impl std::error::Error for InvalidEncoding {}

/// A validated, canonical public encapsulation key.
#[derive(Clone)]
pub struct EncapsulationKey {
    set: ParameterSet,
    bytes: Vec<u8>,
}

impl EncapsulationKey {
    /// Import a public key after checking its length and each polynomial coefficient.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, InvalidEncoding> {
        if !kem::valid_public_key(set, bytes) {
            return Err(InvalidEncoding);
        }
        Ok(Self {
            set,
            bytes: bytes.to_vec(),
        })
    }

    /// Raw public key in the paper's encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Generate a fresh ciphertext and shared secret.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Secret), getrandom::Error> {
        let mut coins = Secret::default();
        getrandom::fill(&mut *coins)?;
        Ok(self.encapsulate_deterministic(&coins))
    }

    /// Low-level entry point for protocols supplying fresh CSPRNG output and for
    /// known-answer tests. Repeating coins under a key repeats the shared secret.
    pub fn encapsulate_deterministic(&self, coins: &[u8; 32]) -> (Vec<u8>, Secret) {
        kem::encapsulate(self.set, &self.bytes, coins)
    }
}
