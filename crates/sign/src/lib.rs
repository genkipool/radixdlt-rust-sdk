//! radixdlt-sign — files signed with a Radix Wallet, off the ledger: no transaction, no fee and
//! no key file to look after.
//!
//! What a wallet signs is a [`Statement`]: the files, by name and SHA-256, and the **purpose** of
//! the signature. The purpose is part of what is signed, so the signature of a document is never
//! accepted as the signature of a software release.
//!
//! 1. Build a [`Statement`] and give its [`Statement::digest`] to the wallet as the ROLA challenge
//!    of an account proof.
//! 2. Keep the answers, one per account, in a [`SignedStatement`]: one JSON file beside the files.
//! 3. Whoever receives them calls [`SignedStatement::verify`] with the accounts they trust
//!    ([`Trust`]), and then [`Statement::check`] with each file.
//!
//! [`release`] does this for software releases, and adds the rule against going back to an older
//! version. [`seal`] reads the certificates that Radix Seal writes (`.radixsig.json`).
//!
//! # The key of the account
//!
//! Everything is checked offline, and only with the key that the account's address derives from.
//! **Changing the keys of the account on the ledger does not cancel that original key**: it is still
//! accepted here, and the new ones never are. If it is stolen, take the account out of [`Trust`] and publish
//! that change.
//!
//! # The origin
//!
//! A wallet signs a challenge for one dApp and one origin, and a login is signed the same way.
//! Use an origin where nobody logs in: a site that could choose the challenge of a login there
//! could ask for the digest of a statement instead.

// In TESTS a panic IS the failure mechanism. Library code keeps the deny.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod hash;
pub mod release;
pub mod seal;
mod signed;
mod statement;

pub use hash::sha256_hex;
pub use signed::{
    ExplainedSignature, Refusal, Signature, SignatureState, SignedStatement, Trust, Verified, MAX_SIGNATURES,
};
pub use statement::{
    file_name_holds, purpose_holds, FileError, SignedFile, Statement, StatementError, MAX_DEPTH, MAX_DETAILS,
    MAX_FILES, MAX_NAME,
};
