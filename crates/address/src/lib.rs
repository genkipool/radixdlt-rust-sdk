//! radixdlt-address — Radix addresses in native Rust: derive the account or identity a public
//! key controls, and encode or read any address (accounts, identities, components, resources,
//! packages…) on any Radix network.
//!
//! Written from the public format — an entity type byte and 29 bytes of identifier, as bech32m
//! (BIP-350) with a human-readable part per entity kind and network — and checked byte for byte
//! against the official Radix library by a separate conformance crate. It does not depend on
//! the Radix engine crates.

// In TESTS a panic IS the failure mechanism. Library code keeps the deny: a panic there is
// taken in the CONSUMER's process, which they neither chose nor can catch.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod address;
mod entity;
mod network;
#[cfg(test)]
mod tests;

pub use address::{Address, Preallocated, PublicKey, ADDRESS_LENGTH};
pub use entity::{AddressKind, EntityType};
pub use network::Network;

use radixdlt_i18n::{tr, Lang};

/// Address errors. Their `Display` text is localized to the system language.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressError {
    /// The public key hex is invalid.
    InvalidHex(String),
    /// The public key is not 32 bytes.
    InvalidKeyLength,
    /// Unknown network id.
    UnknownNetwork(u8),
    /// Could not bech32m-encode the address.
    Encode(String),
    /// The address has uppercase letters; only the lowercase form is accepted.
    NotLowercase,
    /// The address is not valid bech32m (bad characters, bad checksum, or plain bech32).
    NotBech32m,
    /// The address does not hold exactly 30 bytes.
    InvalidLength,
    /// The address starts with a byte that is no entity type.
    UnknownEntityType(u8),
    /// The address is for another network.
    WrongNetwork,
    /// The address's prefix does not match what it names.
    WrongKind,
}

impl std::fmt::Display for AddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        let msg = match self {
            AddressError::InvalidHex(e) => tr!(
                lang,
                format!("invalid public key hex: {e}"),
                format!("clave pública en hex inválida: {e}")
            ),
            AddressError::InvalidKeyLength => tr!(
                lang,
                "invalid Ed25519 public key (32 bytes expected)".to_string(),
                "clave pública Ed25519 inválida (se esperan 32 bytes)".to_string()
            ),
            AddressError::UnknownNetwork(id) => tr!(
                lang,
                format!("unknown network: {id}"),
                format!("red desconocida: {id}")
            ),
            AddressError::Encode(e) => tr!(
                lang,
                format!("could not encode the address: {e}"),
                format!("no se pudo codificar la dirección: {e}")
            ),
            AddressError::NotLowercase => tr!(
                lang,
                "the address must be written in lowercase".to_string(),
                "la dirección debe ir en minúsculas".to_string()
            ),
            AddressError::NotBech32m => tr!(
                lang,
                "not a valid address (bech32m expected)".to_string(),
                "no es una dirección válida (se espera bech32m)".to_string()
            ),
            AddressError::InvalidLength => tr!(
                lang,
                "the address does not hold 30 bytes".to_string(),
                "la dirección no contiene 30 bytes".to_string()
            ),
            AddressError::UnknownEntityType(byte) => tr!(
                lang,
                format!("unknown entity type: {byte:#04x}"),
                format!("tipo de entidad desconocido: {byte:#04x}")
            ),
            AddressError::WrongNetwork => tr!(
                lang,
                "the address is for another network".to_string(),
                "la dirección es de otra red".to_string()
            ),
            AddressError::WrongKind => tr!(
                lang,
                "the address prefix does not match what it names".to_string(),
                "el prefijo de la dirección no corresponde a lo que nombra".to_string()
            ),
        };
        f.write_str(&msg)
    }
}

impl std::error::Error for AddressError {}

/// The networks this SDK derives wallet addresses for: 1 = mainnet, 2 = Stokenet. Any other id
/// is `None`; [`Network::from_id`] also knows the Radix team's test networks.
#[must_use]
pub fn network_by_id(network_id: u8) -> Option<Network> {
    match network_id {
        1 => Some(Network::MAINNET),
        2 => Some(Network::STOKENET),
        _ => None,
    }
}

/// Derives the `account_...` (bech32m) address of an Ed25519 virtual account.
///
/// `public_key_hex` is the 32-byte public key in hex.
///
/// # Errors
/// [`AddressError::InvalidHex`] when the string is not hex, and
/// [`AddressError::InvalidKeyLength`] when it does not decode to exactly 32 bytes. Both are
/// refused rather than padded or truncated: a silently altered key derives a VALID-looking
/// address that nobody holds the key to. [`AddressError::UnknownNetwork`] for an id
/// [`network_by_id`] does not know.
pub fn virtual_account_address(public_key_hex: &str, network_id: u8) -> Result<String, AddressError> {
    ed25519_preallocated(Preallocated::Account, public_key_hex, network_id)
}

/// Derives the `identity_...` (bech32m) address of an Ed25519 virtual identity — a persona's
/// address — the same way [`virtual_account_address`] does an account's.
///
/// # Errors
/// As [`virtual_account_address`].
pub fn virtual_identity_address(public_key_hex: &str, network_id: u8) -> Result<String, AddressError> {
    ed25519_preallocated(Preallocated::Identity, public_key_hex, network_id)
}

fn ed25519_preallocated(
    what: Preallocated,
    public_key_hex: &str,
    network_id: u8,
) -> Result<String, AddressError> {
    let bytes = hex::decode(public_key_hex).map_err(|e| AddressError::InvalidHex(e.to_string()))?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| AddressError::InvalidKeyLength)?;
    let network = network_by_id(network_id).ok_or(AddressError::UnknownNetwork(network_id))?;
    Address::preallocated(what, &PublicKey::Ed25519(key)).encode(&network)
}
