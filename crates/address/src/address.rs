//! A Radix address: 30 bytes (an entity type byte, then 29 bytes that identify the entity),
//! written as bech32m (BIP-350) with a human-readable part made of the entity's kind and the
//! network's suffix, e.g. `account_tdx_2_1…`.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

use crate::{AddressError, AddressKind, EntityType, Network};

/// The length of an address in bytes: the entity type byte and 29 bytes of identifier.
pub const ADDRESS_LENGTH: usize = 30;

/// How many bech32 characters 30 bytes take (240 bits, 5 per character, no padding).
const DATA_CHARS: usize = ADDRESS_LENGTH * 8 / 5;

/// A decoded address. Its first byte is always a known [`EntityType`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address {
    entity: EntityType,
    bytes: [u8; ADDRESS_LENGTH],
}

/// A public key an account or identity can be preallocated for.
///
/// The key is hashed as given, exactly as the ledger does: it is not checked to be a point on
/// its curve, so a malformed key still derives an address — one nobody can sign for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicKey {
    /// A 32-byte Ed25519 public key.
    Ed25519([u8; 32]),
    /// A 33-byte compressed Secp256k1 public key.
    Secp256k1([u8; 33]),
}

/// What a public key's preallocated address is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Preallocated {
    /// The key's account (`account_…`).
    Account,
    /// The key's identity, a persona's address (`identity_…`).
    Identity,
}

impl Address {
    /// The address these 30 bytes are.
    ///
    /// # Errors
    /// [`AddressError::UnknownEntityType`] when the first byte is no entity type.
    pub fn from_bytes(bytes: [u8; ADDRESS_LENGTH]) -> Result<Self, AddressError> {
        let entity = EntityType::from_byte(bytes[0]).ok_or(AddressError::UnknownEntityType(bytes[0]))?;
        Ok(Self { entity, bytes })
    }

    /// The account or identity a public key controls before it exists on ledger: the entity
    /// type for that key's curve, then the last 29 bytes of the key's Blake2b-256 hash.
    #[must_use]
    pub fn preallocated(what: Preallocated, key: &PublicKey) -> Self {
        let (entity, digest) = match (what, key) {
            (Preallocated::Account, PublicKey::Ed25519(k)) => {
                (EntityType::GlobalPreallocatedEd25519Account, blake2b_256(k))
            }
            (Preallocated::Identity, PublicKey::Ed25519(k)) => {
                (EntityType::GlobalPreallocatedEd25519Identity, blake2b_256(k))
            }
            (Preallocated::Account, PublicKey::Secp256k1(k)) => {
                (EntityType::GlobalPreallocatedSecp256k1Account, blake2b_256(k))
            }
            (Preallocated::Identity, PublicKey::Secp256k1(k)) => {
                (EntityType::GlobalPreallocatedSecp256k1Identity, blake2b_256(k))
            }
        };
        let mut bytes = [0u8; ADDRESS_LENGTH];
        bytes[0] = entity.byte();
        bytes[1..].copy_from_slice(&digest[32 - (ADDRESS_LENGTH - 1)..]);
        Self { entity, bytes }
    }

    /// What the address names.
    #[must_use]
    pub fn entity_type(&self) -> EntityType {
        self.entity
    }

    /// The kind of address, as its human-readable prefix says.
    #[must_use]
    pub fn kind(&self) -> AddressKind {
        self.entity.kind()
    }

    /// Its 30 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ADDRESS_LENGTH] {
        &self.bytes
    }

    /// The address as text on `network` (lowercase bech32m).
    ///
    /// # Errors
    /// [`AddressError::Encode`] only if `network` was made by hand with a suffix that no address can
    /// have: the networks of this crate never cause it.
    pub fn encode(&self, network: &Network) -> Result<String, AddressError> {
        let hrp = Hrp::parse(&network.hrp(self.kind().hrp_prefix()))
            .map_err(|e| AddressError::Encode(e.to_string()))?;
        bech32::encode_lower::<Bech32m>(hrp, &self.bytes).map_err(|e| AddressError::Encode(e.to_string()))
    }

    /// Reads an address written for `network`.
    ///
    /// Only the canonical form is accepted: lowercase, bech32m, exactly 30 bytes, a known entity
    /// type, and the human-readable part that entity type has on `network`. An all-uppercase
    /// address, which BIP-350 would allow, is refused: the same address in two spellings is two
    /// strings, and whoever compares them as strings would see two different accounts.
    ///
    /// # Errors
    /// [`AddressError::NotLowercase`], [`AddressError::NotBech32m`] (bad characters, bad checksum,
    /// or a bech32 rather than bech32m checksum), [`AddressError::InvalidLength`],
    /// [`AddressError::UnknownEntityType`], [`AddressError::WrongNetwork`] and
    /// [`AddressError::WrongKind`] (a prefix that does not match the entity type).
    pub fn decode(address: &str, network: &Network) -> Result<Self, AddressError> {
        if address.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(AddressError::NotLowercase);
        }
        let checked = CheckedHrpstring::new::<Bech32m>(address).map_err(|_| AddressError::NotBech32m)?;
        if checked.data_part_ascii_no_checksum().len() != DATA_CHARS {
            return Err(AddressError::InvalidLength);
        }
        let mut bytes = [0u8; ADDRESS_LENGTH];
        for (dst, src) in bytes.iter_mut().zip(checked.byte_iter()) {
            *dst = src;
        }
        let decoded = Self::from_bytes(bytes)?;

        let prefix = decoded.kind().hrp_prefix();
        let hrp = checked.hrp();
        if hrp.as_str() == network.hrp(prefix) {
            return Ok(decoded);
        }
        let same_kind_elsewhere = hrp
            .as_str()
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('_'));
        Err(if same_kind_elsewhere {
            AddressError::WrongNetwork
        } else {
            AddressError::WrongKind
        })
    }
}

fn blake2b_256(data: &[u8]) -> [u8; 32] {
    Blake2b::<U32>::digest(data).into()
}
