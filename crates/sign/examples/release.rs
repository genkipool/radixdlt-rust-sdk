// Examples are demonstrations: `expect` is the idiomatic way to keep them short and to
// show the failure loudly. Library code keeps the deny.
#![allow(clippy::expect_used)]

//! A signed release, from both sides: who publishes it and the program that updates itself.
//!
//!   cargo run -p radixdlt-sign --example release
//!
//! Here a test key signs. With a real wallet, `statement.digest()` is the challenge of an account
//! proof, and the answer has the same four values.

use std::num::NonZeroUsize;

use ed25519_dalek::{Signer, SigningKey};
use radixdlt_address::virtual_account_address;
use radixdlt_rola::signature_message;
use radixdlt_sign::release::{self, may_install, Installed, Release, Version};
use radixdlt_sign::{sha256_hex, Signature, SignedFile, SignedStatement, Trust};

const STOKENET: u8 = 2;
const DAPP: &str = "account_tdx_2_12yf9gd53yfep7a669fv2t3wm7nz9zeezwd04n02a433ker8vza6rhe";
const ORIGIN: &str = "https://releases.example.test";
const PROGRAM: &[u8] = b"the program\n";

fn main() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let public_key = hex::encode(key.verifying_key().to_bytes());
    let account = virtual_account_address(&public_key, STOKENET).expect("an account");

    // --- Who publishes: says what is released and has the wallet sign its digest. ---
    let statement = Release {
        product: "example".into(),
        version: Version::parse("1.3.0").expect("a version"),
        commit: "3ddc15d000000000000000000000000000000000".into(),
    }
    .statement(vec![SignedFile {
        name: "example-linux.tar.gz".into(),
        sha256: sha256_hex(PROGRAM).expect("a hash"),
    }])
    .expect("a statement");
    println!("The wallet signs: {}", statement.digest());

    let message = signature_message(statement.digest(), DAPP, ORIGIN).expect("a message");
    let signature = Signature {
        account: account.clone(),
        dapp: DAPP.into(),
        origin: ORIGIN.into(),
        public_key,
        signature: hex::encode(key.sign(&message).to_bytes()),
    };
    let published = SignedStatement::new(statement, vec![signature])
        .expect("one signature")
        .to_value();
    println!("Published beside the file:\n{published:#}");

    // --- The program that updates itself: the accounts it trusts are compiled into it. ---
    let trust = Trust {
        network_id: STOKENET,
        dapp: DAPP.into(),
        origin: ORIGIN.into(),
        accounts: vec![account],
        threshold: NonZeroUsize::MIN,
    };
    let signed = SignedStatement::from_value(&published).expect("a signed statement");
    let (release, by) = release::verify(&signed, "example", &[trust]).expect("a release we trust");
    println!(
        "{} {}, signed by {}",
        release.product,
        release.version,
        by.accounts.join(", ")
    );

    let installed = Installed {
        version: Version::parse("1.2.0").expect("the installed version"),
        previous: None,
    };
    let step = may_install(release.version, installed, false).expect("not an older version");
    println!("Installing it is: {step:?}");

    let check = |content: &[u8]| signed.statement().check("example-linux.tar.gz", content);
    check(PROGRAM).expect("the file that was signed");
    println!("The file is the one that was signed.");
    let changed = check(b"another program\n").expect_err("a file nobody signed");
    println!("A changed file is refused: {changed}");
}
