use super::*;
use crate::statement::SignedFile;
use ed25519_dalek::{Signer, SigningKey};
use radixdlt_address::virtual_account_address;
use radixdlt_rola::signature_message;
use serde_json::Map;

pub(crate) const DAPP: &str = "account_tdx_2_12yf9gd53yfep7a669fv2t3wm7nz9zeezwd04n02a433ker8vza6rhe";
pub(crate) const ORIGIN: &str = "https://releases.example.test";

pub(crate) fn account(key: u8, network: u8) -> String {
    let key = SigningKey::from_bytes(&[key; 32]);
    virtual_account_address(&hex::encode(key.verifying_key().to_bytes()), network).unwrap()
}

/// What a wallet with this key answers.
pub(crate) fn sign(key: u8, network: u8, digest: &str, dapp: &str, origin: &str) -> Signature {
    let signer = SigningKey::from_bytes(&[key; 32]);
    Signature {
        account: account(key, network),
        dapp: dapp.into(),
        origin: origin.into(),
        public_key: hex::encode(signer.verifying_key().to_bytes()),
        signature: hex::encode(
            signer
                .sign(&signature_message(digest, dapp, origin).unwrap())
                .to_bytes(),
        ),
    }
}

pub(crate) fn trust(network_id: u8, keys: &[u8], threshold: usize) -> Trust {
    Trust {
        network_id,
        dapp: DAPP.into(),
        origin: ORIGIN.into(),
        accounts: keys.iter().map(|key| account(*key, network_id)).collect(),
        threshold: NonZeroUsize::new(threshold).unwrap(),
    }
}

fn statement() -> Statement {
    let file = SignedFile {
        name: "a.txt".into(),
        sha256: "1".repeat(64),
    };
    Statement::new("document", vec![file], Map::new()).unwrap()
}

fn signed_by(keys: &[u8]) -> SignedStatement {
    let statement = statement();
    let signatures = keys
        .iter()
        .map(|key| sign(*key, 2, statement.digest(), DAPP, ORIGIN))
        .collect();
    SignedStatement::new(statement, signatures).unwrap()
}

fn short(signed: usize, needed: usize) -> Result<Verified, Refusal> {
    Err(Refusal::Signers { signed, needed })
}

#[test]
fn a_trusted_account_is_enough_when_one_is_asked_for() {
    let verified = signed_by(&[1]).verify("document", &[trust(2, &[1], 1)]).unwrap();
    assert_eq!((verified.network_id, verified.accounts), (2, vec![account(1, 2)]));
}

#[test]
fn an_account_counts_once_and_only_if_trusted() {
    let two = [trust(2, &[1, 2], 2)];
    assert_eq!(signed_by(&[1, 1]).verify("document", &two), short(1, 2));
    assert_eq!(signed_by(&[1, 3]).verify("document", &two), short(1, 2));
    assert_eq!(signed_by(&[3]).verify("document", &two), short(0, 2));
    assert_eq!(
        signed_by(&[3, 2, 1]).verify("document", &two).unwrap().accounts,
        [account(2, 2), account(1, 2)]
    );
}

/// The reason this crate exists: the signature of one thing is not the signature of another.
#[test]
fn a_signature_for_another_purpose_is_refused() {
    assert_eq!(
        signed_by(&[1]).verify("release", &[trust(2, &[1], 1)]),
        Err(Refusal::Purpose("document".into()))
    );
}

#[test]
fn a_signature_of_something_else_counts_for_nothing() {
    let trusts = [trust(2, &[1], 1)];
    let digest = statement().digest().to_string();
    let other_dapp = account(9, 2);
    let mut forged = sign(1, 2, &digest, DAPP, ORIGIN);
    forged.signature = "00".repeat(64);
    let mut borrowed = sign(3, 2, &digest, DAPP, ORIGIN);
    borrowed.account = account(1, 2);
    // Made for another place and relabelled, so the names agree and only the signature does not.
    let mut relabelled = sign(1, 2, &digest, DAPP, "https://evil.test");
    relabelled.origin = ORIGIN.into();
    for signature in [
        sign(1, 2, &"ab".repeat(32), DAPP, ORIGIN),
        sign(1, 2, &digest, &other_dapp, ORIGIN),
        sign(1, 2, &digest, DAPP, "https://evil.test"),
        forged,
        borrowed,
        relabelled,
    ] {
        let signed = SignedStatement::new(statement(), vec![signature]).unwrap();
        assert_eq!(signed.verify("document", &trusts), short(0, 1));
    }
}

/// A signature that does not hold does not take the place of a later one that does.
#[test]
fn a_false_signature_does_not_block_the_true_one() {
    let mut signed = signed_by(&[1, 1]);
    signed.signatures[0].signature = "00".repeat(64);
    assert!(signed.verify("document", &[trust(2, &[1], 1)]).is_ok());
}

#[test]
fn accounts_of_two_networks_are_not_added_up() {
    let statement = statement();
    let signatures = vec![
        sign(1, 1, statement.digest(), DAPP, ORIGIN),
        sign(2, 2, statement.digest(), DAPP, ORIGIN),
    ];
    let signed = SignedStatement::new(statement, signatures).unwrap();
    let trusts = [trust(1, &[1, 2], 2), trust(2, &[1, 2], 2)];
    assert_eq!(signed.verify("document", &trusts), short(1, 2));
    assert_eq!(
        signed
            .verify("document", &[trust(1, &[2], 1), trust(2, &[2], 1)])
            .unwrap()
            .network_id,
        2
    );
}

#[test]
fn without_accounts_to_trust_nothing_is_accepted() {
    assert_eq!(signed_by(&[1]).verify("document", &[]), short(0, 1));
    assert_eq!(
        signed_by(&[1]).verify("document", &[trust(2, &[], 1)]),
        short(0, 1)
    );
}

/// The refusal tells about the network that was closest to being enough.
#[test]
fn the_refusal_counts_on_the_closest_network() {
    let trusts = [trust(1, &[1, 2], 2), trust(2, &[1, 2, 3], 3)];
    assert_eq!(signed_by(&[1, 2]).verify("document", &trusts), short(2, 3));
    let trusts = [trust(2, &[1, 2, 3], 3), trust(1, &[1, 2], 2)];
    assert_eq!(signed_by(&[1, 2]).verify("document", &trusts), short(2, 3));
    // As close as each other: the first one.
    let trusts = [trust(2, &[1, 2, 3], 3), trust(1, &[1], 1)];
    assert_eq!(signed_by(&[1, 2]).verify("document", &trusts), short(2, 3));
}

#[test]
fn what_is_written_is_read_the_same() {
    let signed = signed_by(&[1, 2]);
    assert_eq!(SignedStatement::from_value(&signed.to_value()).unwrap(), signed);
}

#[test]
fn a_kind_of_signature_from_the_future_is_left_out() {
    let mut value = signed_by(&[1]).to_value();
    let list = value["signatures"].as_array_mut().unwrap();
    list.insert(0, json!({ "account": "x", "proof": { "curve": "delegated" } }));
    list.insert(0, Value::Null);
    let read = SignedStatement::from_value(&value).unwrap();
    assert_eq!(read, signed_by(&[1]));
}

#[test]
fn another_shape_is_refused() {
    let good = signed_by(&[1]).to_value();
    let mut extra = good.clone();
    extra["note"] = Value::from("x");
    let mut many = good.clone();
    many["signatures"] = Value::from(vec![good["signatures"][0].clone(); MAX_SIGNATURES + 1]);
    for value in [
        extra,
        json!([]),
        json!({ "statement": good["statement"], "signatures": 1 }),
    ] {
        assert_eq!(SignedStatement::from_value(&value), Err(StatementError::Shape));
    }
    let count = StatementError::SignatureCount(MAX_SIGNATURES + 1);
    assert_eq!(SignedStatement::from_value(&many), Err(count.clone()));
    let one = signed_by(&[1]).signatures()[0].clone();
    assert_eq!(
        SignedStatement::new(statement(), vec![one; MAX_SIGNATURES + 1]),
        Err(count)
    );
    let mut most = good.clone();
    most["signatures"] = Value::from(vec![good["signatures"][0].clone(); MAX_SIGNATURES]);
    assert_eq!(
        SignedStatement::from_value(&most).unwrap().signatures().len(),
        MAX_SIGNATURES
    );
}
