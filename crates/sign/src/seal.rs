//! Reading the certificates of Radix Seal (`contract.pdf.radixsig.json`).
//!
//! Radix Seal signs one document with one or several accounts. Its certificate says which document
//! by its Blake2b-256, and every wallet signs the Blake2b-256 of the certificate's `payload`.
//! It does **not** say what the signature is for, so a certificate is never accepted where a
//! [`crate::Statement`] is asked for.
//!
//! Only what can be known offline is checked. A signature that Radix Seal recorded on the ledger,
//! one with a Secp256k1 key and one of an account whose owner keys were changed are
//! [`SealState::NotChecked`]: Radix Seal itself checks those, with a Gateway.

use std::io::{self, Read};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use radixdlt_i18n::{tr, Lang};
use radixdlt_rola::{canonical_json, verify_account_proof, AccountProof, RolaError};
use serde_json::Value;

use crate::hash::{blake2b256_hex, is_lower_hex};

/// The most signatures a certificate has.
const MAX_SEAL_SIGNATURES: usize = 50;
/// What a payload has: these keys and no other.
const PAYLOAD_KEYS: [&str; 12] = [
    "v",
    "docHash",
    "hashAlg",
    "fileName",
    "fileSize",
    "message",
    "disclosure",
    "email",
    "signers",
    "timestamp",
    "networkId",
    "nonce",
];

/// The JSON is not a certificate of Radix Seal. `Display` is localized to the system language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotASeal;

impl std::fmt::Display for NotASeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(tr!(
            Lang::detect(),
            "this JSON is not a certificate of Radix Seal",
            "este JSON no es un certificado de Radix Seal"
        ))
    }
}

impl std::error::Error for NotASeal {}

/// What is known, offline, about one signature of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealState {
    /// The account signed the certificate.
    Valid,
    /// It did not: the signature is false or for something else.
    Invalid,
    /// It takes the ledger to know (see [the module](self)).
    NotChecked,
}

/// One signature of a certificate. The account is as it came in the file, which anybody can write:
/// escape it before printing or logging it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealSignature {
    /// The account that the certificate says signed.
    pub account: String,
    /// Whether it did.
    pub state: SealState,
}

/// A certificate of Radix Seal, read and with its signatures checked. Its texts are as they came in
/// the file, which anybody can write: escape them before printing or logging them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    /// The document's Blake2b-256, in lower-case hex.
    pub document: String,
    /// The document's name when it was signed.
    pub file_name: String,
    /// The message signed with the document, or empty.
    pub message: String,
    /// The network of the accounts.
    pub network_id: u8,
    /// The accounts that had to sign. When the certificate names none, those that say they signed.
    pub required: Vec<String>,
    /// The signatures, in the order of the certificate.
    pub signatures: Vec<SealSignature>,
    /// The certificate refers to a signing request on the ledger, which is what says who had to
    /// sign: [`Seal::complete`] is then false.
    pub on_ledger_request: bool,
}

impl Seal {
    /// Reads a certificate and checks its signatures, made for `dapp` and `origin`: those of the
    /// Radix Seal that wrote it.
    ///
    /// # Errors
    /// [`NotASeal`] when it is not a certificate in every detail that is signed.
    pub fn read(certificate: &Value, dapp: &str, origin: &str) -> Result<Seal, NotASeal> {
        read(certificate, dapp, origin).ok_or(NotASeal)
    }

    /// Whether `content` is the document that was signed.
    ///
    /// # Errors
    /// Whatever reading fails with.
    pub fn is_of(&self, content: impl Read) -> io::Result<bool> {
        Ok(blake2b256_hex(content)? == self.document)
    }

    /// Whether every account that had to sign did, as far as can be known offline.
    #[must_use]
    pub fn complete(&self) -> bool {
        let signed = |account: &String| {
            self.signatures
                .iter()
                .any(|s| s.account == *account && s.state == SealState::Valid)
        };
        !self.on_ledger_request && !self.required.is_empty() && self.required.iter().all(signed)
    }
}

fn read(certificate: &Value, dapp: &str, origin: &str) -> Option<Seal> {
    let payload = certificate.get("payload")?;
    let fields = payload.as_object()?;
    let text = |key: &str| fields.get(key).and_then(Value::as_str);
    let known =
        fields.len() == PAYLOAD_KEYS.len() && PAYLOAD_KEYS.iter().all(|key| fields.contains_key(*key));
    let document = text("docHash")?.to_string();
    if !known
        || fields.get("v")?.as_u64() != Some(1)
        || text("hashAlg") != Some("blake2b-256")
        || !is_lower_hex(&document, 64)
    {
        return None;
    }
    let network_id = u8::try_from(fields.get("networkId")?.as_u64()?).ok()?;
    let challenge = hex::encode(Blake2b::<U32>::digest(canonical_json(payload)?));
    let signatures: Vec<SealSignature> = certificate
        .get("signatures")?
        .as_array()
        .filter(|list| (1..=MAX_SEAL_SIGNATURES).contains(&list.len()))?
        .iter()
        .map(|entry| {
            let account = entry.get("signerAccount")?.as_str()?.to_string();
            let state = state_of(
                entry.get("proof")?,
                &account,
                &challenge,
                (dapp, origin),
                network_id,
            )?;
            Some(SealSignature { account, state })
        })
        .collect::<Option<_>>()?;
    let mut required: Vec<String> = fields
        .get("signers")?
        .as_array()?
        .iter()
        .map(|account| account.as_str().map(str::to_string))
        .collect::<Option<_>>()?;
    if required.is_empty() {
        required = signatures.iter().map(|s| s.account.clone()).collect();
        required.sort();
        required.dedup();
    }
    Some(Seal {
        document,
        file_name: text("fileName")?.to_string(),
        message: text("message")?.to_string(),
        network_id,
        required,
        signatures,
        on_ledger_request: certificate
            .get("request")
            .is_some_and(|request| !request.is_null()),
    })
}

fn state_of(
    proof: &Value,
    account: &str,
    challenge: &str,
    (dapp, origin): (&str, &str),
    network_id: u8,
) -> Option<SealState> {
    if proof.is_null() {
        return Some(SealState::NotChecked);
    }
    let text = |key: &str| proof.get(key).and_then(Value::as_str);
    if text("curve")? != "curve25519" {
        return Some(SealState::NotChecked);
    }
    let proof = AccountProof {
        address: account.to_string(),
        public_key_hex: text("publicKey")?.to_string(),
        signature_hex: text("signature")?.to_string(),
    };
    Some(
        match verify_account_proof(&proof, challenge, dapp, origin, network_id) {
            Ok(()) => SealState::Valid,
            // The key did sign, but the address does not derive from it: whether it may sign for this
            // account is written on the ledger.
            Err(RolaError::AddressMismatch { .. }) => SealState::NotChecked,
            Err(_) => SealState::Invalid,
        },
    )
}

#[cfg(test)]
mod tests;
