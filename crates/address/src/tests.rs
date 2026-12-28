use super::*;

const PUBKEY: &str = "fb92c06213fa5d789d90eafb919f2705fc2d665e918ffe69ceaf35a22531f32c";

#[test]
fn derives_known_address() {
    // Real key/address (Stokenet).
    let expected = "account_tdx_2_129uh80n80uc4dxr3qt8gyj5tfdsm27dle2sapu5yn55j0e73megq4x";
    let derived = virtual_account_address(PUBKEY, 2).expect("derivation");
    assert_eq!(derived, expected);
}

/// A persona's address comes from the same key by a DIFFERENT derivation: it must never come
/// out equal to the account's, or a persona proof would pass as an account proof.
#[test]
fn an_identity_is_not_the_account_of_the_same_key() {
    let identity = virtual_identity_address(PUBKEY, 2).expect("derivation");
    assert!(identity.starts_with("identity_tdx_2_1"), "{identity}");
    assert_ne!(identity, virtual_account_address(PUBKEY, 2).expect("derivation"));
}

/// The fields of `Network` are public, so its suffix can be any text.
#[test]
fn a_network_whose_suffix_no_address_can_have_is_an_error() {
    let network = Network {
        hrp_suffix: "with a space",
        ..Network::MAINNET
    };
    let address = virtual_account_address(PUBKEY, 1).expect("derivation");
    let address = Address::decode(&address, &Network::MAINNET).expect("a valid address");
    assert!(matches!(address.encode(&network), Err(AddressError::Encode(_))));
}

#[test]
fn unknown_network_errors() {
    assert_eq!(
        virtual_account_address(PUBKEY, 9),
        Err(AddressError::UnknownNetwork(9))
    );
}

#[test]
fn a_key_of_the_wrong_length_or_not_hex_is_refused() {
    assert_eq!(
        virtual_account_address(&PUBKEY[2..], 2),
        Err(AddressError::InvalidKeyLength)
    );
    assert_eq!(
        virtual_account_address(&format!("{PUBKEY}00"), 2),
        Err(AddressError::InvalidKeyLength)
    );
    assert!(matches!(
        virtual_account_address("zz", 2),
        Err(AddressError::InvalidHex(_))
    ));
}

/// Each id must map to ITS network and nothing else. The address prefix comes from here, so
/// a swapped or dropped arm derives a perfectly valid-looking address on the wrong ledger —
/// which is how funds go somewhere nobody holds the key to.
#[test]
fn every_network_id_maps_to_its_own_network() {
    assert_eq!(network_by_id(1), Some(Network::MAINNET));
    assert_eq!(network_by_id(2), Some(Network::STOKENET));
    assert_eq!(Network::MAINNET.hrp_suffix, "rdx");
    assert_eq!(Network::STOKENET.hrp_suffix, "tdx_2_");
    for network in Network::ALL {
        assert_eq!(Network::from_id(network.id), Some(network));
    }
}

/// An unknown id is `None`, not a default. Falling back to a network would mean deriving an
/// address for a chain the caller never asked about.
#[test]
fn an_unknown_network_id_has_no_network() {
    for id in [0u8, 3, 99, 255] {
        assert!(network_by_id(id).is_none(), "id {id} must not resolve");
        assert!(Network::from_id(id).is_none(), "id {id} must not resolve");
    }
    // The team's test networks are known, but wallet addresses are derived for 1 and 2 only.
    assert!(network_by_id(Network::ADAPANET.id).is_none());
}

/// The same key on two networks is two different accounts. Verification depends on it.
#[test]
fn the_same_key_derives_a_different_address_per_network() {
    let pk = "b".repeat(64);
    let main = virtual_account_address(&pk, 1);
    let stoke = virtual_account_address(&pk, 2);
    assert!(main.is_ok() && stoke.is_ok());
    assert_ne!(main.unwrap(), stoke.unwrap());
}

#[test]
fn every_entity_type_round_trips_through_its_byte() {
    let known: Vec<EntityType> = (0..=255u8).filter_map(EntityType::from_byte).collect();
    assert_eq!(known.len(), 22);
    for entity in known {
        assert_eq!(EntityType::from_byte(entity.byte()), Some(entity));
    }
}

/// The prefix each entity byte is written with: the public format, which the conformance crate
/// also checks against the official library on every network.
#[test]
fn every_entity_type_has_its_prefix() {
    let table: [(u8, &str); 22] = [
        (0x0d, "package"),
        (0x86, "consensusmanager"),
        (0x83, "validator"),
        (0x82, "transactiontracker"),
        (0xc0, "component"),
        (0xc1, "account"),
        (0xc2, "identity"),
        (0xc3, "accesscontroller"),
        (0xc4, "pool"),
        (0xc5, "pool"),
        (0xc6, "pool"),
        (0x68, "locker"),
        (0xd1, "account"),
        (0xd2, "identity"),
        (0x51, "account"),
        (0x52, "identity"),
        (0x5d, "resource"),
        (0x58, "internal_vault"),
        (0x9a, "resource"),
        (0x98, "internal_vault"),
        (0xf8, "internal_component"),
        (0xb0, "internal_keyvaluestore"),
    ];
    for (byte, prefix) in table {
        let entity = EntityType::from_byte(byte).unwrap_or_else(|| panic!("{byte:#04x} unknown"));
        assert_eq!(entity.byte(), byte);
        assert_eq!(entity.kind().hrp_prefix(), prefix, "{entity:?}");
    }
}

/// Vectors produced by the official Radix library (radix-common): see `conformance/address`.
#[test]
fn official_vectors_encode_and_decode() {
    for (network, bytes_hex, text) in OFFICIAL {
        let bytes: [u8; ADDRESS_LENGTH] = hex::decode(bytes_hex).unwrap().try_into().unwrap();
        let address = Address::from_bytes(bytes).unwrap();
        assert_eq!(address.encode(network).unwrap(), *text);
        assert_eq!(Address::decode(text, network).unwrap(), address);
    }
}

#[test]
fn preallocated_secp256k1_matches_the_official_library() {
    let key: [u8; 33] = hex::decode(SECP256K1_KEY).unwrap().try_into().unwrap();
    let key = PublicKey::Secp256k1(key);
    let account = Address::preallocated(Preallocated::Account, &key);
    let identity = Address::preallocated(Preallocated::Identity, &key);
    assert_eq!(account.encode(&Network::MAINNET).unwrap(), SECP256K1_ACCOUNT);
    assert_eq!(identity.encode(&Network::MAINNET).unwrap(), SECP256K1_IDENTITY);
}

fn sample() -> String {
    virtual_account_address(PUBKEY, 2).unwrap()
}

#[test]
fn a_canonical_address_decodes_to_its_kind() {
    let address = Address::decode(&sample(), &Network::STOKENET).unwrap();
    assert_eq!(address.kind(), AddressKind::Account);
    assert_eq!(
        address.entity_type(),
        EntityType::GlobalPreallocatedEd25519Account
    );
}

#[test]
fn uppercase_and_mixed_case_are_refused() {
    let text = sample();
    assert_eq!(
        Address::decode(&text.to_uppercase(), &Network::STOKENET),
        Err(AddressError::NotLowercase)
    );
    let mixed = text.replacen('a', "A", 1);
    assert_eq!(
        Address::decode(&mixed, &Network::STOKENET),
        Err(AddressError::NotLowercase)
    );
}

#[test]
fn another_network_is_refused() {
    assert_eq!(
        Address::decode(&sample(), &Network::MAINNET),
        Err(AddressError::WrongNetwork)
    );
}

#[test]
fn a_prefix_that_does_not_match_the_entity_is_refused() {
    // The account's bytes under the resource prefix, with a valid checksum.
    let address = Address::decode(&sample(), &Network::STOKENET).unwrap();
    let hrp = bech32::Hrp::parse("resource_tdx_2_").unwrap();
    let forged = bech32::encode_lower::<bech32::Bech32m>(hrp, address.as_bytes()).unwrap();
    assert_eq!(
        Address::decode(&forged, &Network::STOKENET),
        Err(AddressError::WrongKind)
    );
}

#[test]
fn plain_bech32_is_refused() {
    let address = Address::decode(&sample(), &Network::STOKENET).unwrap();
    let hrp = bech32::Hrp::parse("account_tdx_2_").unwrap();
    let bech32 = bech32::encode_lower::<bech32::Bech32>(hrp, address.as_bytes()).unwrap();
    assert_eq!(
        Address::decode(&bech32, &Network::STOKENET),
        Err(AddressError::NotBech32m)
    );
}

#[test]
fn a_changed_character_breaks_the_checksum() {
    let text = sample();
    let separator = text.rfind('1').unwrap();
    for i in separator + 1..text.len() {
        let mut chars: Vec<char> = text.chars().collect();
        chars[i] = if chars[i] == 'q' { 'p' } else { 'q' };
        let changed: String = chars.into_iter().collect();
        assert_eq!(
            Address::decode(&changed, &Network::STOKENET),
            Err(AddressError::NotBech32m),
            "{changed}"
        );
    }
}

#[test]
fn too_short_too_long_and_unknown_entities_are_refused() {
    let hrp = bech32::Hrp::parse("account_tdx_2_").unwrap();
    let short = bech32::encode_lower::<bech32::Bech32m>(hrp, &[0x51; 29]).unwrap();
    let long = bech32::encode_lower::<bech32::Bech32m>(hrp, &[0x51; 31]).unwrap();
    let unknown = bech32::encode_lower::<bech32::Bech32m>(hrp, &[0x00; 30]).unwrap();
    assert_eq!(
        Address::decode(&short, &Network::STOKENET),
        Err(AddressError::InvalidLength)
    );
    assert_eq!(
        Address::decode(&long, &Network::STOKENET),
        Err(AddressError::InvalidLength)
    );
    assert_eq!(
        Address::decode(&unknown, &Network::STOKENET),
        Err(AddressError::UnknownEntityType(0))
    );
    assert_eq!(
        Address::from_bytes([0u8; 30]),
        Err(AddressError::UnknownEntityType(0))
    );
}

#[test]
fn garbage_is_refused() {
    for text in [
        "",
        "account_tdx_2_1",
        "account",
        "1qqqqqq",
        "account_tdx_2_1b",
        " account_tdx_2_1",
    ] {
        assert!(Address::decode(text, &Network::STOKENET).is_err(), "{text:?}");
    }
}

#[test]
fn every_error_has_a_message() {
    let errors = [
        AddressError::InvalidHex("x".into()),
        AddressError::InvalidKeyLength,
        AddressError::UnknownNetwork(9),
        AddressError::Encode("x".into()),
        AddressError::NotLowercase,
        AddressError::NotBech32m,
        AddressError::InvalidLength,
        AddressError::UnknownEntityType(0),
        AddressError::WrongNetwork,
        AddressError::WrongKind,
    ];
    for error in errors {
        assert!(!error.to_string().is_empty());
    }
}

include!("official_vectors.rs");
