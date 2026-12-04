// SPDX-License-Identifier: Apache-2.0
use super::*;
use ring::digest::{SHA256, digest};

fn hex_digest(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn input(mul: usize, add: usize) -> [u8; 32] {
    std::array::from_fn(|i| (mul * i + add) as u8)
}

fn kat_fill<const N: usize>(parts: [[u8; 32]; N]) -> impl FnMut(&mut [u8]) -> Result<(), Error> {
    let mut parts = parts.into_iter();
    move |out| {
        out.copy_from_slice(&parts.next().expect("unexpected entropy request"));
        Ok(())
    }
}

fn client(group: Group) -> Box<ClientShare> {
    let k = group.parameters().rank();
    Box::new(
        group
            .client(&mut kat_fill([
                input(3, k),
                input(3, k + 96),
                input(11, 17),
            ]))
            .unwrap(),
    )
}

fn server(group: Group, offer: &[u8]) -> Result<CompletedKeyExchange, Error> {
    group.server(offer, &mut kat_fill([input(7, 1), input(13, 19)]))
}

// Complete client/server shares and secrets from Draft01 §8.1, including the
// prescribed ciphertext mutation and its full hybrid implicit-rejection value.
#[test]
fn draft01_known_answers() {
    let vectors = [
        [
            "4a4817fc15635a7ed6cbe3ed2c122b33f6fbd90b864dc43a1b0bd7aee3549ec6",
            "2190fe6c62f1535096789b80fe13a4f51f2a29548b5d0a0b80e127279b529453",
            "9b036ef359c8416aa1ff1658023b48232ae850b50c00f66dbbfbf0482dbdf550",
            "50c9a9037a97f0ede14aaf39664d316e6491819fab38d68821405cd4d00a4683",
        ],
        [
            "0a0fc5a893fa334bd1533f32331ce6b65ef1de19190f8778958dbe0055eece7c",
            "5ff746e6038d29cffa771244edd531613aa20a55595d7d5dee67b948c3ec4894",
            "7ea6e82ca3fd0bd372d381a4978b1ede8e9aae2ffd14e77e9aeb50bbd27f1ac0",
            "225a3d91eca5739240428b17511f90e2fdec3cd49ff49d862f768d5438b24075",
        ],
        [
            "d6b0a48816399b29af936a9a16a0ef96701e6b94c1407327836d240d8ae8d710",
            "c4df683707a80edd91f4b5aff750948a87377963b8ed669726dd9934a2596ef8",
            "446cf212acff3b50cd3363ae45e45cbb87e3f7f7bcb7abeff0ebbbff76f577e7",
            "c9a5595f441f41cdb8e20fd3d4bb9df128cb279ef8006b0deb2f39e2e28079c1",
        ],
    ];
    for (&group, expected) in ALL_GROUPS.into_iter().zip(vectors) {
        let active = client(group);
        assert_eq!(hex_digest(active.pub_key()), expected[0]);
        let reply = server(group, active.pub_key()).unwrap();
        assert_eq!(hex_digest(&reply.pub_key), expected[1]);
        assert_eq!(hex_digest(reply.secret.secret_bytes()), expected[2]);
        let real = active.complete(&reply.pub_key).unwrap();
        assert_eq!(real.secret_bytes(), reply.secret.secret_bytes());
        assert_eq!(real.secret_bytes().len(), 64);
        let mut changed = reply.pub_key;
        changed[17] ^= 1;
        let rejected = client(group).complete(&changed).unwrap();
        assert_eq!(hex_digest(rejected.secret_bytes()), expected[3]);
    }
}

fn invalid<T>(result: Result<T, Error>) {
    assert!(matches!(
        result,
        Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
    ));
}

#[test]
fn share_lengths_and_public_coefficient_boundaries() {
    for &g in ALL_GROUPS {
        let offer = client(g).share.clone();
        for len in [0, 1, offer.len() - 1, offer.len() + 1] {
            invalid(g.server(&vec![0; len], &mut |_| {
                panic!("invalid lengths must precede RNG use")
            }));
        }
        for len in [
            0,
            1,
            g.parameters().ciphertext_len() + 31,
            g.parameters().ciphertext_len() + 33,
        ] {
            invalid(client(g).complete(&vec![0; len]));
        }
        // The last pair of t_hat coefficients is next to the arbitrary 32-byte rho.
        let end = g.parameters().public_key_len() - 32;
        for (packed, valid) in [
            ([0x00, 0x0d, 0xd0], true),  // 3328, 3328
            ([0x01, 0x0d, 0xd0], false), // 3329, 3328
            ([0x00, 0x1d, 0xd0], false), // 3328, 3329
        ] {
            let mut modified = offer.clone();
            modified[end - 3..end].copy_from_slice(&packed);
            modified[end..end + 32].fill(0xff);
            if valid {
                assert!(server(g, &modified).is_ok());
            } else {
                invalid(g.server(&modified, &mut |_| {
                    panic!("invalid encoding must precede RNG use")
                }));
            }
        }
    }
}

#[test]
fn x25519_input_decoding_and_contributory_check() {
    let g = Group::Kaiburr1792;
    let offer = client(g).share.clone();
    let reply = server(g, &offer).unwrap();
    let mut high = offer.clone();
    *high.last_mut().unwrap() ^= 0x80;
    let same = server(g, &high).unwrap();
    assert_eq!(reply.secret.secret_bytes(), same.secret.secret_bytes());
    let mut answer = reply.pub_key.clone();
    *answer.last_mut().unwrap() ^= 0x80;
    assert_eq!(
        client(g).complete(&answer).unwrap().secret_bytes(),
        reply.secret.secret_bytes()
    );

    let mut a = offer.clone();
    a[g.parameters().public_key_len()..].fill(0);
    a[g.parameters().public_key_len()] = 9;
    let mut b = a.clone();
    // 2^255 - 19 + 9 is a second encoding of the base point.
    b[g.parameters().public_key_len()..].fill(0xff);
    b[g.parameters().public_key_len()] = 0xf6;
    *b.last_mut().unwrap() = 0x7f;
    assert_eq!(
        server(g, &a).unwrap().secret.secret_bytes(),
        server(g, &b).unwrap().secret.secret_bytes()
    );
    for low in [0, 1] {
        let mut a = offer.clone();
        a[g.parameters().public_key_len()..].fill(0);
        a[g.parameters().public_key_len()] = low;
        invalid(server(g, &a));
        let mut b = reply.pub_key.clone();
        b[g.parameters().ciphertext_len()..].fill(0);
        b[g.parameters().ciphertext_len()] = low;
        invalid(client(g).complete(&b));
    }
}

#[test]
fn entropy_failures_abort_both_roles() {
    fn fail_at(n: usize) -> impl FnMut(&mut [u8]) -> Result<(), Error> {
        let mut i = 0;
        move |out| {
            i += 1;
            out.fill(0xa5);
            if i == n {
                Err(Error::FailedToGetRandomBytes)
            } else {
                Ok(())
            }
        }
    }
    let g = Group::Kaiburr1792;
    let offer = client(g);
    for n in 1..=3 {
        assert!(matches!(
            g.client(&mut fail_at(n)),
            Err(Error::FailedToGetRandomBytes)
        ));
    }
    for n in 1..=2 {
        assert!(matches!(
            g.server(offer.pub_key(), &mut fail_at(n)),
            Err(Error::FailedToGetRandomBytes)
        ));
    }
}

#[test]
fn tls13_only_without_component_share_reuse() {
    for (i, group) in ALL_GROUPS.iter().enumerate() {
        assert_eq!(u16::from(group.name()), 0xfeb3 + i as u16);
        assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(!group.fips());
        assert!(group.start().unwrap().hybrid_component().is_none());
    }
}
