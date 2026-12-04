// SPDX-License-Identifier: Apache-2.0
//! Kaiburr–X25519 Draft01 key exchange for rustls 0.23.
//! Install the desired groups in a local CryptoProvider's `kx_groups`.
//! These experimental private-use groups are defined for TLS 1.3.
//!
//! An application using rustls's `ring` feature can select a single group.
//!
//! ```
//! use rustls_kaiburr::Group;
//! let mut provider = rustls::crypto::ring::default_provider();
//! provider.kx_groups = vec![&Group::Kaiburr1792];
//! let builder = rustls::ClientConfig::builder_with_provider(provider.into())
//!     .with_protocol_versions(&[&rustls::version::TLS13])?;
//! # let _ = builder;
//! # Ok::<(), rustls::Error>(())
//! ```
#![forbid(unsafe_code)]

use kaiburr_kem::{DecapsulationKey, EncapsulationKey, ParameterSet, Secret};

use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};

/// A Draft01 hybrid of one Kaiburr parameter set and ephemeral X25519.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Group {
    /// Kaiburr1792X25519Draft01 (0xFEB3).
    Kaiburr1792,
    /// Kaiburr4608X25519Draft01 (0xFEB4).
    Kaiburr4608,
    /// Kaiburr6144X25519Draft01 (0xFEB5).
    Kaiburr6144,
}

/// All three Draft01 groups in increasing rank order.
pub const ALL_GROUPS: [&Group; 3] = [
    &Group::Kaiburr1792,
    &Group::Kaiburr4608,
    &Group::Kaiburr6144,
];

type Fill<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<(), Error>;

fn os_random(out: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(out).map_err(|_| Error::FailedToGetRandomBytes)
}

fn fresh(fill: Fill<'_>) -> Result<Secret, Error> {
    let mut bytes = Secret::default();
    fill(&mut bytes[..])?;
    Ok(bytes)
}

fn invalid_share() -> Error {
    PeerMisbehaved::InvalidKeyShare.into()
}

fn split_share(peer: &[u8], kem_len: usize) -> Result<(&[u8], &[u8; 32]), Error> {
    if peer.len() != kem_len + 32 {
        return Err(invalid_share());
    }
    let (kem, x) = peer.split_at(kem_len);
    Ok((kem, x.try_into().map_err(|_| invalid_share())?))
}

fn agree(x: StaticSecret, peer: &[u8; 32]) -> Result<x25519_dalek::SharedSecret, Error> {
    let secret = x.diffie_hellman(&PublicKey::from(*peer));
    if !secret.was_contributory() {
        return Err(invalid_share());
    }
    Ok(secret)
}

fn combine(kem: Secret, x: x25519_dalek::SharedSecret) -> SharedSecret {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&kem[..]);
    out.extend_from_slice(x.as_bytes());
    out.into() // rustls takes ownership and zeroizes this allocation on drop
}

impl Group {
    /// The provider's exact wire-profile name.
    pub fn tls_name(self) -> &'static str {
        match self {
            Self::Kaiburr1792 => "Kaiburr1792X25519Draft01",
            Self::Kaiburr4608 => "Kaiburr4608X25519Draft01",
            Self::Kaiburr6144 => "Kaiburr6144X25519Draft01",
        }
    }

    fn parameters(self) -> ParameterSet {
        match self {
            Self::Kaiburr1792 => ParameterSet::Kaiburr1792,
            Self::Kaiburr4608 => ParameterSet::Kaiburr4608,
            Self::Kaiburr6144 => ParameterSet::Kaiburr6144,
        }
    }

    fn client(self, fill: Fill<'_>) -> Result<ClientShare, Error> {
        let d = fresh(fill)?;
        let z = fresh(fill)?;
        let x = StaticSecret::from(*fresh(fill)?);
        let decaps = self.parameters().key_from_seeds(&d, z);
        let mut share = decaps.encapsulation_key().as_bytes().to_vec();
        share.extend_from_slice(PublicKey::from(&x).as_bytes());
        Ok(ClientShare {
            group: self,
            decaps,
            x,
            share,
        })
    }

    fn server(self, offer: &[u8], fill: Fill<'_>) -> Result<CompletedKeyExchange, Error> {
        let (ek, peer_x) = split_share(offer, self.parameters().public_key_len())?;
        let ek =
            EncapsulationKey::from_bytes(self.parameters(), ek).map_err(|_| invalid_share())?;
        let message = fresh(fill)?;
        let x = StaticSecret::from(*fresh(fill)?);
        let public_x = PublicKey::from(&x);
        let x_secret = agree(x, peer_x)?;
        let (mut response, kem_secret) = ek.encapsulate_deterministic(&message);
        response.extend_from_slice(public_x.as_bytes());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: response,
            secret: combine(kem_secret, x_secret),
        })
    }
}

impl SupportedKxGroup for Group {
    fn name(&self) -> NamedGroup {
        NamedGroup::Unknown(match self {
            Self::Kaiburr1792 => 0xFEB3,
            Self::Kaiburr4608 => 0xFEB4,
            Self::Kaiburr6144 => 0xFEB5,
        })
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(self.client(&mut os_random)?))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        self.server(peer, &mut os_random)
    }
}

struct ClientShare {
    group: Group,
    decaps: DecapsulationKey,
    x: StaticSecret,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ClientShare {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, peer_x) = split_share(peer, self.group.parameters().ciphertext_len())?;
        let x_secret = agree(self.x, peer_x)?;
        Ok(combine(
            self.decaps
                .decapsulate(ciphertext)
                .map_err(|_| invalid_share())?,
            x_secret,
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.group.name()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

#[cfg(test)]
mod tests;
