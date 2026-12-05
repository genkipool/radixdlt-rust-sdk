//! `radixdlt-address` against the official Radix library, byte for byte: thousands of addresses
//! of every kind on every network the official library names, encoded and decoded both ways,
//! and the malformed inputs each must refuse.

use radix_common::address::{AddressBech32Decoder, AddressBech32Encoder};
use radix_common::crypto::{hash, Ed25519PrivateKey, Secp256k1PrivateKey};
use radix_common::network::NetworkDefinition;
use radix_common::types::{ComponentAddress, GlobalAddress, InternalAddress};
use radixdlt_address::{Address, AddressError, Network, Preallocated, PublicKey};

/// Keys per curve and network.
const KEYS: u64 = 500;
/// Random bodies per entity byte and network.
const BODIES: u64 = 50;

fn networks() -> Vec<(NetworkDefinition, Network)> {
    let official = [
        NetworkDefinition::mainnet(),
        NetworkDefinition::stokenet(),
        NetworkDefinition::adapanet(),
        NetworkDefinition::nebunet(),
        NetworkDefinition::kisharnet(),
        NetworkDefinition::ansharnet(),
        NetworkDefinition::zabanet(),
        NetworkDefinition::localnet(),
        NetworkDefinition::simulator(),
    ];
    assert_eq!(
        official.len(),
        Network::ALL.len(),
        "a network is missing on one side"
    );
    official
        .into_iter()
        .map(|o| {
            let mine = Network::from_id(o.id).unwrap_or_else(|| panic!("network {} unknown", o.id));
            assert_eq!(mine.hrp_suffix, o.hrp_suffix, "suffix of {}", o.logical_name);
            assert_eq!(mine.logical_name, o.logical_name);
            (o, mine)
        })
        .collect()
}

/// What the official library reads `text` as on `network`: the 30 bytes, or `None` if refused.
fn official_decode(network: &NetworkDefinition, text: &str) -> Option<Vec<u8>> {
    let decoder = AddressBech32Decoder::new(network);
    GlobalAddress::try_from_bech32(&decoder, text)
        .map(|a| a.as_node_id().0.to_vec())
        .or_else(|| InternalAddress::try_from_bech32(&decoder, text).map(|a| a.as_node_id().0.to_vec()))
}

/// Checks one address both ways and returns its text.
fn same_both_ways(official: &NetworkDefinition, mine: &Network, bytes: &[u8]) -> String {
    let expected = AddressBech32Encoder::new(official)
        .encode(bytes)
        .expect("official encode");
    let address = Address::from_bytes(bytes.try_into().expect("30 bytes")).expect("known entity");
    let text = address.encode(mine).expect("encode");
    assert_eq!(text, expected, "encoding of {}", hex::encode(bytes));
    assert_eq!(
        Address::decode(&expected, mine),
        Ok(address),
        "decoding {expected}"
    );
    assert_eq!(
        official_decode(official, &text).as_deref(),
        Some(bytes),
        "official reading {text}"
    );
    text
}

#[test]
fn preallocated_accounts_and_identities_match() {
    let mut count = 0;
    for (official, mine) in networks() {
        for i in 1..=KEYS {
            let ed = Ed25519PrivateKey::from_u64(i).expect("key").public_key();
            let k1 = Secp256k1PrivateKey::from_u64(i).expect("key").public_key();
            let cases = [
                (
                    ComponentAddress::preallocated_account_from_public_key(&ed),
                    Preallocated::Account,
                    PublicKey::Ed25519(ed.0),
                ),
                (
                    ComponentAddress::preallocated_identity_from_public_key(&ed),
                    Preallocated::Identity,
                    PublicKey::Ed25519(ed.0),
                ),
                (
                    ComponentAddress::preallocated_account_from_public_key(&k1),
                    Preallocated::Account,
                    PublicKey::Secp256k1(k1.0),
                ),
                (
                    ComponentAddress::preallocated_identity_from_public_key(&k1),
                    Preallocated::Identity,
                    PublicKey::Secp256k1(k1.0),
                ),
            ];
            for (expected, what, key) in cases {
                let derived = Address::preallocated(what, &key);
                assert_eq!(
                    derived.as_bytes().as_slice(),
                    expected.as_bytes(),
                    "{what:?} of {key:?}"
                );
                same_both_ways(&official, &mine, expected.as_bytes());
                count += 1;
            }
        }
    }
    println!("preallocated accounts and identities: {count}");
    assert_eq!(count, 9 * KEYS * 4);
}

/// Every possible first byte, with random bodies: where the official encoder writes an address,
/// this crate writes the same one; where it refuses (no such entity type), so does this crate.
#[test]
fn every_entity_byte_on_every_network_matches() {
    let (mut written, mut refused) = (0u64, 0u64);
    for (official, mine) in networks() {
        let encoder = AddressBech32Encoder::new(&official);
        for byte in 0..=255u8 {
            for n in 0..BODIES {
                let mut bytes = [0u8; 30];
                bytes[0] = byte;
                bytes[1..].copy_from_slice(&hash(format!("{}-{byte}-{n}", official.id)).0[3..]);
                match encoder.encode(&bytes) {
                    Ok(_) => {
                        same_both_ways(&official, &mine, &bytes);
                        written += 1;
                    }
                    Err(_) => {
                        assert_eq!(
                            Address::from_bytes(bytes),
                            Err(AddressError::UnknownEntityType(byte))
                        );
                        refused += 1;
                    }
                }
            }
        }
    }
    println!("entity sweep: {written} written, {refused} refused by both");
    assert_eq!(written, 9 * 22 * BODIES, "22 entity types on 9 networks");
}

fn samples(official: &NetworkDefinition, mine: &Network) -> Vec<(String, [u8; 30])> {
    // An account, an identity, a component, both resources and a package.
    [0x51u8, 0xd2, 0xc0, 0x5d, 0x9a, 0x0d]
        .into_iter()
        .map(|byte| {
            let mut bytes = [0u8; 30];
            bytes[0] = byte;
            bytes[1..].copy_from_slice(&hash([byte, official.id]).0[3..]);
            (same_both_ways(official, mine, &bytes), bytes)
        })
        .collect()
}

#[test]
fn both_refuse_another_network_and_another_kind() {
    let all = networks();
    let mut checked = 0;
    for (official, mine) in &all {
        for (text, bytes) in samples(official, mine) {
            for (other_official, other) in all.iter().filter(|(_, n)| n.id != mine.id) {
                assert_eq!(
                    Address::decode(&text, other),
                    Err(AddressError::WrongNetwork),
                    "{text}"
                );
                assert_eq!(official_decode(other_official, &text), None, "{text}");
                checked += 1;
            }
            for prefix in [
                "account",
                "identity",
                "component",
                "resource",
                "package",
                "validator",
            ] {
                let kind = Address::from_bytes(bytes).expect("known").kind().hrp_prefix();
                if prefix == kind {
                    continue;
                }
                let hrp = bech32::Hrp::parse(&format!("{prefix}_{}", mine.hrp_suffix)).expect("hrp");
                let forged = bech32::encode_lower::<bech32::Bech32m>(hrp, &bytes).expect("encode");
                assert_eq!(
                    Address::decode(&forged, mine),
                    Err(AddressError::WrongKind),
                    "{forged}"
                );
                assert_eq!(official_decode(official, &forged), None, "{forged}");
                checked += 1;
            }
        }
    }
    println!("wrong network / wrong kind refusals: {checked}");
}

#[test]
fn both_refuse_bech32_mixed_case_bad_characters_and_wrong_lengths() {
    let mut checked = 0;
    for (official, mine) in networks() {
        for (text, bytes) in samples(&official, &mine) {
            let hrp = bech32::Hrp::parse(text.split_at(text.rfind('1').expect("separator")).0).expect("hrp");

            // Plain bech32 (BIP-173), not bech32m.
            let plain = bech32::encode_lower::<bech32::Bech32>(hrp, &bytes).expect("encode");
            assert_eq!(
                Address::decode(&plain, &mine),
                Err(AddressError::NotBech32m),
                "{plain}"
            );
            assert_eq!(official_decode(&official, &plain), None);

            // Mixed case: refused by both.
            let mixed: String = text
                .chars()
                .enumerate()
                .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c })
                .collect();
            assert_eq!(Address::decode(&mixed, &mine), Err(AddressError::NotLowercase));
            assert_eq!(official_decode(&official, &mixed), None);

            // All uppercase: BIP-350 allows it and the official library reads it; this crate
            // refuses it on purpose (one address, one spelling). Asserted so a change on either
            // side is seen.
            let upper = text.to_ascii_uppercase();
            assert_eq!(Address::decode(&upper, &mine), Err(AddressError::NotLowercase));
            assert_eq!(
                official_decode(&official, &upper).as_deref(),
                Some(bytes.as_slice())
            );

            // Every single-character change in the data part breaks the checksum.
            let data_start = text.rfind('1').expect("separator") + 1;
            for i in data_start..text.len() {
                for replacement in ['q', 'p', 'z', '7', 'l'] {
                    let mut changed = text.clone().into_bytes();
                    if changed[i] == replacement as u8 {
                        continue;
                    }
                    changed[i] = replacement as u8;
                    let changed = String::from_utf8(changed).expect("ascii");
                    assert!(Address::decode(&changed, &mine).is_err(), "{changed}");
                    assert_eq!(official_decode(&official, &changed), None, "{changed}");
                    checked += 1;
                }
            }

            // Characters outside the bech32 alphabet.
            for bad in ['b', 'i', 'o', '!'] {
                let changed = format!("{}{bad}{}", &text[..data_start], &text[data_start + 1..]);
                assert_eq!(Address::decode(&changed, &mine), Err(AddressError::NotBech32m));
                assert_eq!(official_decode(&official, &changed), None);
            }

            // One byte short or long, with a valid checksum.
            for len in [29, 31] {
                let mut resized = bytes.to_vec();
                resized.resize(len, 0x42);
                let wrong = bech32::encode_lower::<bech32::Bech32m>(hrp, &resized).expect("encode");
                assert_eq!(
                    Address::decode(&wrong, &mine),
                    Err(AddressError::InvalidLength),
                    "{wrong}"
                );
                assert_eq!(official_decode(&official, &wrong), None);
            }
            checked += 10;
        }
    }
    println!("malformed refusals: {checked}");
}
