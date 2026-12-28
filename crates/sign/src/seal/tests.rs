use super::*;
use crate::{SignedStatement, StatementError};

/// Certificates written by Radix Seal's own code, signed with test keys, with the challenge it
/// derived and the answer that `@radixdlt/rola` gave for each signature (`null`: on the ledger).
fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/radix-seal.json")).unwrap()
}

fn case(name: &str) -> Value {
    let all = vectors();
    let cases = all["cases"].as_array().unwrap();
    cases.iter().find(|case| case["name"] == name).unwrap()["certificate"].clone()
}

fn seal(certificate: &Value) -> Result<Seal, NotASeal> {
    let all = vectors();
    Seal::read(
        certificate,
        all["dapp"].as_str().unwrap(),
        all["origin"].as_str().unwrap(),
    )
}

#[test]
fn the_answers_are_those_of_radix_seal() {
    let all = vectors();
    let cases = all["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let read = seal(&case["certificate"]).unwrap();
        let states: Vec<SealState> = read.signatures.iter().map(|s| s.state).collect();
        let expected: Vec<SealState> = case["verdicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|verdict| match (name, verdict.as_bool()) {
                // Radix Seal asks the ledger whether the key may sign for the account.
                ("signed by the key of another account", Some(false)) | (_, None) => SealState::NotChecked,
                (_, Some(true)) => SealState::Valid,
                (_, Some(false)) => SealState::Invalid,
            })
            .collect();
        assert_eq!(states, expected, "{name}");
        assert!(read.is_of(all["document"].as_str().unwrap().as_bytes()).unwrap());
        assert!(!read.is_of("another document".as_bytes()).unwrap());
    }
}

#[test]
fn it_is_complete_when_everybody_who_had_to_sign_did() {
    for (name, complete) in [
        ("one signer", true),
        ("two signers, both signed", true),
        ("two signers, one signed", false),
        ("message changed after signing", false),
        ("signed by the key of another account", false),
        ("on the ledger", false),
    ] {
        assert_eq!(seal(&case(name)).unwrap().complete(), complete, "{name}");
    }
}

/// With a request on the ledger, the certificate alone does not say who had to sign.
#[test]
fn a_request_on_the_ledger_leaves_it_incomplete() {
    let mut certificate = case("one signer");
    certificate["request"] = Value::Null;
    assert!(seal(&certificate).unwrap().complete());
    certificate["request"] = serde_json::json!({ "networkId": 2, "requestId": "x" });
    let read = seal(&certificate).unwrap();
    assert!(read.on_ledger_request && !read.complete());
}

#[test]
fn what_was_signed_can_be_read() {
    let read = seal(&case("one signer")).unwrap();
    assert_eq!(read.file_name, "contrato ñ \"1\".txt");
    assert_eq!(read.message, "Conforme\nsalvo error 😀");
    assert_eq!(read.network_id, 2);
    assert_eq!(read.required, [read.signatures[0].account.clone()]);
}

#[test]
fn a_secp256k1_signature_is_not_checked() {
    let mut certificate = case("one signer");
    certificate["signatures"][0]["proof"]["curve"] = Value::from("secp256k1");
    assert_eq!(
        seal(&certificate).unwrap().signatures[0].state,
        SealState::NotChecked
    );
}

#[test]
fn what_is_not_a_certificate_is_refused() {
    let good = case("one signer");
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut value = good.clone();
        change(&mut value);
        seal(&value)
    };
    for refused in [
        seal(&Value::Null),
        changed(&|v| v["payload"]["extra"] = Value::from(1)),
        changed(&|v| {
            v["payload"].as_object_mut().unwrap().remove("nonce");
        }),
        changed(&|v| v["payload"]["v"] = Value::from(2)),
        changed(&|v| v["payload"]["hashAlg"] = Value::from("sha256")),
        changed(&|v| v["payload"]["docHash"] = Value::from("AB".repeat(32))),
        changed(&|v| v["payload"]["networkId"] = Value::from(300)),
        changed(&|v| v["payload"]["fileSize"] = Value::from(1.5)),
        changed(&|v| v["signatures"] = Value::Array(Vec::new())),
        changed(&|v| v["signatures"] = Value::from(vec![v["signatures"][0].clone(); 51])),
        changed(&|v| v["signatures"][0]["proof"] = Value::from("x")),
    ] {
        assert_eq!(refused, Err(NotASeal));
    }
    assert!(changed(&|v| v["signatures"] = Value::from(vec![v["signatures"][0].clone(); 50])).is_ok());
}

/// A certificate of Radix Seal does not say what it is for, so it is not a signed statement.
#[test]
fn a_certificate_is_not_a_signed_statement() {
    assert_eq!(
        SignedStatement::from_value(&case("one signer")),
        Err(StatementError::Shape)
    );
}
