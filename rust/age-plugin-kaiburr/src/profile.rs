// SPDX-License-Identifier: Apache-2.0
//! Wire profile in SPEC.md. Deterministic wrapping is private to this module and its tests.
use age_core::format::{FILE_KEY_BYTES, FileKey};
use age_core::primitives::{aead_decrypt, aead_encrypt};
use age_core::secrecy::ExposeSecret;
use kaiburr_kem::{DecapsulationKey, EncapsulationKey, ParameterSet, Secret};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

pub const NAME: &str = "kaiburr";
pub const TAG: &str = "amcrypto.jp/age/kaiburr-1792-x25519-v1";
const SET: ParameterSet = ParameterSet::Kaiburr1792;
const VERSION: u8 = 1;
const PUBLIC_LEN: usize = SET.public_key_len();
const RECIPIENT_LEN: usize = 1 + PUBLIC_LEN + 32;
const CT_LEN: usize = SET.ciphertext_len();
pub const BODY_LEN: usize = CT_LEN + 32 + FILE_KEY_BYTES + 16;
pub const IDENTITY_LEN: usize = 1 + 3 * 32;
pub type IdentityBytes = Zeroizing<[u8; IDENTITY_LEN]>;

pub fn new_identity() -> Result<IdentityBytes, getrandom::Error> {
    let mut bytes = Zeroizing::new([0; IDENTITY_LEN]);
    bytes[0] = VERSION;
    getrandom::fill(&mut bytes[1..])?;
    Ok(bytes)
}

// A unique little-endian representative makes a saved identity regenerate the
// exact public bytes included in the combiner. All inputs here are public.
fn canonical_x(bytes: &[u8; 32]) -> bool {
    const P: [u8; 32] = {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    };
    bytes.iter().rev().lt(P.iter().rev())
}

fn agree(scalar: &StaticSecret, peer: &PublicKey) -> Option<SharedSecret> {
    let shared = scalar.diffie_hellman(peer);
    shared.was_contributory().then_some(shared)
}

fn wrapping_key(
    kem_secret: &Secret,
    dh: &SharedSecret,
    ct: &[u8],
    eph: &PublicKey,
    kem_pk: &EncapsulationKey,
    x_pk: &PublicKey,
) -> Secret {
    let mut h = Sha3_256::new();
    h.update(&kem_secret[..]);
    h.update(dh.as_bytes());
    h.update(ct);
    h.update(eph.as_bytes());
    h.update(kem_pk.as_bytes());
    h.update(x_pk.as_bytes());
    h.update(TAG.as_bytes());
    let mut key = Secret::default();
    h.finalize_into((&mut *key).into());
    key
}

pub struct Recipient {
    kem: EncapsulationKey,
    x: PublicKey,
}

impl Recipient {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != RECIPIENT_LEN || bytes[0] != VERSION {
            return Err("invalid Kaiburr recipient version or length");
        }
        let kem = EncapsulationKey::from_bytes(SET, &bytes[1..1 + PUBLIC_LEN])
            .map_err(|_| "invalid Kaiburr public key")?;
        let x: &[u8; 32] = bytes[1 + PUBLIC_LEN..].try_into().expect("checked length");
        if !canonical_x(x) {
            return Err("invalid X25519 public key encoding");
        }
        Ok(Self {
            kem,
            x: PublicKey::from(*x),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(RECIPIENT_LEN);
        bytes.push(VERSION);
        bytes.extend_from_slice(self.kem.as_bytes());
        bytes.extend_from_slice(self.x.as_bytes());
        bytes
    }

    pub fn wrap(&self, file_key: &FileKey) -> Result<Vec<u8>, &'static str> {
        let mut coins = Zeroizing::new([0; 64]);
        getrandom::fill(&mut *coins).map_err(|_| "operating system randomness unavailable")?;
        self.wrap_with(&coins, file_key)
    }

    fn wrap_with(&self, coins: &[u8; 64], file_key: &FileKey) -> Result<Vec<u8>, &'static str> {
        let scalar = StaticSecret::from(*coins.last_chunk::<32>().unwrap());
        let eph = PublicKey::from(&scalar);
        let dh = agree(&scalar, &self.x).ok_or("non-contributory X25519 recipient")?;
        let (mut body, secret) = self
            .kem
            .encapsulate_deterministic(coins.first_chunk().unwrap());
        let key = wrapping_key(&secret, &dh, &body, &eph, &self.kem, &self.x);
        body.extend_from_slice(eph.as_bytes());
        body.extend_from_slice(&aead_encrypt(&key, file_key.expose_secret()));
        Ok(body)
    }
}

pub struct Identity {
    kem: DecapsulationKey,
    scalar: StaticSecret,
    x: PublicKey,
}

impl Identity {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != IDENTITY_LEN || bytes[0] != VERSION {
            return Err("invalid Kaiburr identity version or length");
        }
        let d = bytes[1..33].try_into().expect("checked length");
        let mut z = Secret::default();
        z.copy_from_slice(&bytes[33..65]);
        let scalar = StaticSecret::from(*bytes.last_chunk::<32>().unwrap());
        let x = PublicKey::from(&scalar);
        Ok(Self {
            kem: SET.key_from_seeds(d, z),
            scalar,
            x,
        })
    }

    pub fn recipient(&self) -> Recipient {
        Recipient {
            kem: self.kem.encapsulation_key().clone(),
            x: self.x,
        }
    }

    // The absence of a public recipient fingerprint is intentional. A well-formed
    // stanza whose tag fails authentication can belong to another identity.
    pub fn unwrap(&self, body: &[u8; BODY_LEN]) -> Option<FileKey> {
        let ct = &body[..CT_LEN];
        let encoded_x = body[CT_LEN..].first_chunk::<32>()?;
        if !canonical_x(encoded_x) {
            return None;
        }
        let eph = PublicKey::from(*encoded_x);
        let dh = agree(&self.scalar, &eph)?;
        let secret = self.kem.decapsulate(ct).ok()?;
        let key = wrapping_key(
            &secret,
            &dh,
            ct,
            &eph,
            self.kem.encapsulation_key(),
            &self.x,
        );
        let result = aead_decrypt(&key, FILE_KEY_BYTES, &body[CT_LEN + 32..]).ok()?;
        Some(FileKey::init_with_mut(|out| {
            out.copy_from_slice(result.expose_secret())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: &[u8; RECIPIENT_LEN] = include_bytes!("../interop/vectors/recipient.bin");
    const BODY: &[u8; BODY_LEN] = include_bytes!("../interop/vectors/stanza-body.bin");

    fn fixture_identity() -> [u8; IDENTITY_LEN] {
        let mut bytes = [VERSION; IDENTITY_LEN];
        for (i, b) in bytes[1..].iter_mut().enumerate() {
            *b = i as u8;
        }
        bytes
    }

    #[test]
    fn openssl_known_answers() {
        let id = Identity::parse(&fixture_identity()).unwrap();
        assert_eq!(id.recipient().encode(), *PUBLIC);
        let to = Recipient::parse(PUBLIC).unwrap();
        let key = FileKey::new(Box::new(std::array::from_fn(|i| 160 + i as u8)));
        let coins = std::array::from_fn(|i| 96 + i as u8);
        assert_eq!(to.wrap_with(&coins, &key).unwrap(), *BODY);
        assert_eq!(
            id.unwrap(BODY).unwrap().expose_secret(),
            key.expose_secret()
        );
    }

    #[test]
    fn both_components_and_wrapped_key_are_bound() {
        let raw = fixture_identity();
        let id = Identity::parse(&raw).unwrap();
        for pos in [
            0,
            CT_LEN - 1,
            CT_LEN,
            CT_LEN + 31,
            CT_LEN + 32,
            BODY_LEN - 1,
        ] {
            let mut body = *BODY;
            body[pos] ^= 1;
            assert!(id.unwrap(&body).is_none());
        }
        // The high bit is ignored by the X25519 ladder. This alternate wire
        // representation must never authenticate.
        let mut alias = *BODY;
        alias[CT_LEN + 31] ^= 0x80;
        assert!(id.unwrap(&alias).is_none());
        for pos in [1, 70] {
            let mut other = raw;
            other[pos] ^= 0x04;
            assert!(Identity::parse(&other).unwrap().unwrap(BODY).is_none());
        }
    }

    #[test]
    fn reject_bad_serializations_and_noncontributory_inputs() {
        for key in [&PUBLIC[..0], &PUBLIC[..PUBLIC.len() - 1]] {
            assert!(Recipient::parse(key).is_err());
        }
        let mut bad = *PUBLIC;
        bad[0] = 2;
        assert!(Recipient::parse(&bad).is_err());
        bad = *PUBLIC;
        bad[1..4].fill(0xff);
        assert!(Recipient::parse(&bad).is_err());
        bad = *PUBLIC;
        bad[PUBLIC_LEN + 1..].fill(0xff);
        assert!(Recipient::parse(&bad).is_err());
        bad[PUBLIC_LEN + 1..].fill(0);
        let file_key = FileKey::new(Box::new([3; 16]));
        assert!(
            Recipient::parse(&bad)
                .unwrap()
                .wrap_with(&[5; 64], &file_key)
                .is_err()
        );
        let mut raw = fixture_identity();
        raw[0] = 2;
        assert!(Identity::parse(&raw).is_err());
        assert!(Identity::parse(&raw[..96]).is_err());
        let id = Identity::parse(&fixture_identity()).unwrap();
        let mut body = *BODY;
        body[CT_LEN..CT_LEN + 32].fill(0);
        assert!(id.unwrap(&body).is_none());
    }
}
