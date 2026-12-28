//! `radix-sign`: signs files with the Radix Wallet on the phone, and checks those signatures.
//!
//! What is signed, and the file that keeps the signature, are those of `radixdlt-sign`. This
//! program adds what a person needs to use it: pairing the phone with a QR, asking it for the
//! signature, and reading and writing the files.

// In TESTS a panic IS the failure mechanism.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod files;
pub mod phone;
