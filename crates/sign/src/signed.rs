//! A statement with its signatures, and the accounts whose signature counts.

use std::num::NonZeroUsize;

use radixdlt_i18n::{tr, Lang};
use radixdlt_rola::{verify_account_proof, AccountProof};
use serde_json::{json, Value};

use crate::statement::{shown, Statement, StatementError};

/// The most signatures that are read.
pub const MAX_SIGNATURES: usize = 64;

/// One account's signature: the account proof a wallet answered, and what it was asked for.
///
/// Its texts are as they came in the file, which anybody can write. To print or log one, use
/// [`SignedStatement::explain`], or escape it before.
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

    /// Whether the account it names signed `digest` for the network, the dApp and the origin of
    /// `trust`.
    fn holds(&self, digest: &str, trust: &Trust) -> bool {
        let proof = AccountProof {
            address: self.account.clone(),
            public_key_hex: self.public_key.clone(),
            signature_hex: self.signature.clone(),
        };
        verify_account_proof(&proof, digest, &trust.dapp, &trust.origin, trust.network_id).is_ok()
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

/// Whether one signature counts for a [`Trust`], and why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureState {
    /// It counts.
    Counted,
    /// An earlier signature of the same account already counted.
    Repeated,
    /// The account is not in the list.
    NotTrusted,
    /// It says it was made for another dApp.
    OtherDapp,
    /// It says it was made for another origin.
    OtherOrigin,
    /// It is not a signature of this statement by that account.
    False,
}

/// What [`SignedStatement::explain`] says of one signature. `Display` is localized to the system
/// language and safe to print: one line, with the account escaped and cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainedSignature {
    /// The account that the file says signed, as it came.
    pub account: String,
    /// Whether it counts.
    pub state: SignatureState,
}

impl std::fmt::Display for ExplainedSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        let state = match self.state {
            SignatureState::Counted => tr!(lang, "valid", "válida"),
            SignatureState::Repeated => {
                tr!(lang, "repeated, it counts once", "repetida, cuenta una sola vez")
            }
            SignatureState::NotTrusted => tr!(lang, "not a trusted account", "no es una cuenta de confianza"),
            SignatureState::OtherDapp => tr!(lang, "made for another dApp", "hecha para otra dApp"),
            SignatureState::OtherOrigin => tr!(lang, "made for another origin", "hecha para otro origen"),
            SignatureState::False => tr!(lang, "false, or of something else", "falsa, o de otra cosa"),
        };
        write!(f, "{}: {state}", shown(&self.account))
    }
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
    /// Not enough trusted accounts signed it. [`SignedStatement::explain`] says why each signature
    /// does not count. Those left out when the file was read are not there: see
    /// [`SignedStatement::ignored`].
    Signers {
        /// How many did, for the [`Trust`] that came closest.
        signed: usize,
        /// How many that [`Trust`] needs.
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
                format!("this was signed for another purpose: «{}»", shown(p)),
                format!("esto se firmó para otra cosa: «{}»", shown(p))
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
    ignored: usize,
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
            ignored: 0,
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

    /// How many signatures of the file were left out because they are not of a kind known here.
    #[must_use]
    pub fn ignored(&self) -> usize {
        self.ignored
    }

    /// Reads `{ "statement": …, "signatures": [ … ] }`. A signature of a kind not known here is
    /// left out, so that a later version can add kinds without breaking this one; it counts for
    /// nothing, and [`SignedStatement::ignored`] says how many there were.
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
        let statement = Statement::from_value(object.get("statement").ok_or(StatementError::Shape)?)?;
        let known: Vec<Signature> = signatures.iter().filter_map(Signature::from_value).collect();
        Ok(SignedStatement {
            statement,
            ignored: signatures.len() - known.len(),
            signatures: known,
        })
    }

    /// The signed statement as JSON.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let signatures: Vec<Value> = self.signatures.iter().map(Signature::to_value).collect();
        json!({ "statement": self.statement.to_value(), "signatures": signatures })
    }

    /// What each signature is worth for `trust`, in the order of the file: to tell the user, or the
    /// log, why [`SignedStatement::verify`] refuses. Those left out when the file was read are not
    /// here: see [`SignedStatement::ignored`].
    #[must_use]
    pub fn explain(&self, trust: &Trust) -> Vec<ExplainedSignature> {
        let mut explained: Vec<ExplainedSignature> = Vec::new();
        for signature in &self.signatures {
            let account = &signature.account;
            // The signature itself is the last thing looked at: it is what takes time.
            let state = if !trust.accounts.contains(account) {
                SignatureState::NotTrusted
            } else if explained
                .iter()
                .any(|e| e.state == SignatureState::Counted && e.account == *account)
            {
                SignatureState::Repeated
            } else if signature.dapp != trust.dapp {
                SignatureState::OtherDapp
            } else if signature.origin != trust.origin {
                SignatureState::OtherOrigin
            } else if signature.holds(self.statement.digest(), trust) {
                SignatureState::Counted
            } else {
                SignatureState::False
            };
            explained.push(ExplainedSignature {
                account: account.clone(),
                state,
            });
        }
        explained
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
            let accounts: Vec<String> = self
                .explain(trust)
                .into_iter()
                .filter(|signature| signature.state == SignatureState::Counted)
                .map(|signature| signature.account)
                .collect();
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
