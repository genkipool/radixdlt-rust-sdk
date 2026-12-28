//! A statement with its signatures, and the accounts whose signature counts.

use std::num::NonZeroUsize;

use radixdlt_i18n::{tr, Lang};
use radixdlt_rola::{verify_account_proof, AccountProof};
use serde_json::{json, Value};

use crate::statement::{Statement, StatementError};

/// The most signatures that are read.
pub const MAX_SIGNATURES: usize = 64;

/// One account's signature: the account proof a wallet answered, and what it was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The `account_…` address that signs.
    pub account: String,
    /// The dApp definition the wallet signed for.
    pub dapp: String,
    /// The origin the wallet signed for.
    pub origin: String,
    /// Its Ed25519 public key, in hex.
    pub public_key: String,
    /// The signature, in hex.
    pub signature: String,
}

impl Signature {
    /// The signature that `value` spells, or `None` when it is not one of the kind known here.
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Signature> {
        let text = |value: &Value, key: &str| Some(value.get(key)?.as_str()?.to_string());
        let proof = value.get("proof")?;
        (proof.get("curve")?.as_str()? == "curve25519").then_some(())?;
        Some(Signature {
            account: text(value, "account")?,
            dapp: text(value, "dapp")?,
            origin: text(value, "origin")?,
            public_key: text(proof, "publicKey")?,
            signature: text(proof, "signature")?,
        })
    }

    /// The signature as JSON.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "account": self.account, "dapp": self.dapp, "origin": self.origin,
            "proof": { "curve": "curve25519", "publicKey": self.public_key, "signature": self.signature },
        })
    }

    /// Whether the account it names, on this network, signed `digest` for `dapp` and `origin`.
    fn holds(&self, digest: &str, network_id: u8, dapp: &str, origin: &str) -> bool {
        let proof = AccountProof {
            address: self.account.clone(),
            public_key_hex: self.public_key.clone(),
            signature_hex: self.signature.clone(),
        };
        self.dapp == dapp
            && self.origin == origin
            && verify_account_proof(&proof, digest, dapp, origin, network_id).is_ok()
    }
}

/// Whose signatures count on one network, and how many are needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    /// The network the accounts are on: 1 for Mainnet, 2 for Stokenet.
    pub network_id: u8,
    /// The dApp definition the signatures must be made for.
    pub dapp: String,
    /// The origin the signatures must be made for.
    pub origin: String,
    /// The accounts whose signature counts.
    pub accounts: Vec<String>,
    /// How many different accounts of the list must sign.
    pub threshold: NonZeroUsize,
}

/// Who signed a statement that [`SignedStatement::verify`] accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The network whose accounts signed.
    pub network_id: u8,
    /// The trusted accounts that signed, in the order of their signatures.
    pub accounts: Vec<String>,
}

/// Why a signed statement is refused. `Display` is localized to the system language.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// It is not a statement.
    Statement(StatementError),
    /// It was signed for another purpose, which is given.
    Purpose(String),
    /// It is a statement of a release, but not the release it should be.
    Release(crate::release::ReleaseError),
    /// Not enough trusted accounts signed it.
    Signers {
        /// How many did, on the network that came closest.
        signed: usize,
        /// How many that network needs.
        needed: usize,
    },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        let msg = match self {
            Refusal::Statement(e) => return std::fmt::Display::fmt(e, f),
            Refusal::Release(e) => return std::fmt::Display::fmt(e, f),
            Refusal::Purpose(p) => tr!(
                lang,
                format!("this was signed for another purpose: «{p}»"),
                format!("esto se firmó para otra cosa: «{p}»")
            ),
            Refusal::Signers { signed, needed } => tr!(
                lang,
                format!("valid signatures from trusted accounts: {signed}; needed: {needed}"),
                format!("firmas válidas de cuentas de confianza: {signed}; hacen falta: {needed}")
            ),
        };
        f.write_str(&msg)
    }
}

impl std::error::Error for Refusal {}

impl From<StatementError> for Refusal {
    fn from(e: StatementError) -> Self {
        Refusal::Statement(e)
    }
}

/// A statement and the signatures collected for it: the JSON file that travels with the files.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedStatement {
    statement: Statement,
    signatures: Vec<Signature>,
}

impl SignedStatement {
    /// `statement` with the signatures collected for it, which are not checked here.
    ///
    /// # Errors
    /// [`StatementError::SignatureCount`] for more than [`MAX_SIGNATURES`]: nobody could read it.
    pub fn new(statement: Statement, signatures: Vec<Signature>) -> Result<SignedStatement, StatementError> {
        if signatures.len() > MAX_SIGNATURES {
            return Err(StatementError::SignatureCount(signatures.len()));
        }
        Ok(SignedStatement {
            statement,
            signatures,
        })
    }

    /// What is signed.
    #[must_use]
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// The signatures, not checked yet: [`SignedStatement::verify`] checks them.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// Reads `{ "statement": …, "signatures": [ … ] }`. A signature of a kind not known here is
    /// left out, so that a later version can add kinds without breaking this one; it counts for
    /// nothing.
    ///
    /// # Errors
    /// [`StatementError::Shape`] for another shape, [`StatementError::SignatureCount`] for more
    /// than [`MAX_SIGNATURES`], and whatever [`Statement::from_value`] refuses.
    pub fn from_value(value: &Value) -> Result<SignedStatement, StatementError> {
        let object = value
            .as_object()
            .filter(|object| object.len() == 2)
            .ok_or(StatementError::Shape)?;
        let signatures = object
            .get("signatures")
            .and_then(Value::as_array)
            .ok_or(StatementError::Shape)?;
        // Before reading them: also those that are left out count.
        if signatures.len() > MAX_SIGNATURES {
            return Err(StatementError::SignatureCount(signatures.len()));
        }
        SignedStatement::new(
            Statement::from_value(object.get("statement").ok_or(StatementError::Shape)?)?,
            signatures.iter().filter_map(Signature::from_value).collect(),
        )
    }

    /// The signed statement as JSON.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let signatures: Vec<Value> = self.signatures.iter().map(Signature::to_value).collect();
        json!({ "statement": self.statement.to_value(), "signatures": signatures })
    }

    /// The accounts of `network_id` that did sign this for `dapp` and `origin`, each once, in the
    /// order of their signatures. Anybody can sign anything: that an account is here does not say
    /// that it is one to trust.
    #[must_use]
    pub fn signers(&self, network_id: u8, dapp: &str, origin: &str) -> Vec<String> {
        let mut accounts: Vec<String> = Vec::new();
        for signature in &self.signatures {
            // Cheapest first: a repeated account is not verified again.
            if !accounts.contains(&signature.account)
                && signature.holds(self.statement.digest(), network_id, dapp, origin)
            {
                accounts.push(signature.account.clone());
            }
        }
        accounts
    }

    /// Checks that this was signed for `purpose` by enough of the accounts of ONE of `trusts`.
    /// It does not look at the files: [`Statement::check`] does.
    ///
    /// # Errors
    /// The [`Refusal`] that applies.
    pub fn verify(&self, purpose: &str, trusts: &[Trust]) -> Result<Verified, Refusal> {
        if self.statement.purpose() != purpose {
            return Err(Refusal::Purpose(self.statement.purpose().to_string()));
        }
        let mut closest: Option<(usize, usize)> = None;
        for trust in trusts {
            let needed = trust.threshold.get();
            let mut accounts = self.signers(trust.network_id, &trust.dapp, &trust.origin);
            accounts.retain(|account| trust.accounts.contains(account));
            if accounts.len() >= needed {
                return Ok(Verified {
                    network_id: trust.network_id,
                    accounts,
                });
            }
            let missing = |(signed, needed): (usize, usize)| needed - signed;
            let here = (accounts.len(), needed);
            if closest.is_none_or(|best| missing(here) < missing(best)) {
                closest = Some(here);
            }
        }
        let (signed, needed) = closest.unwrap_or((0, 1));
        Err(Refusal::Signers { signed, needed })
    }
}

#[cfg(test)]
pub(crate) mod tests;
