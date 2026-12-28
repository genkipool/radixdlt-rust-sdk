use super::*;
use crate::signed::tests::{sign, trust, DAPP, ORIGIN};
use crate::{sha256_hex, StatementError};

fn files() -> Vec<SignedFile> {
    vec![SignedFile {
        name: "radixd-x86_64.tar.gz".into(),
        sha256: sha256_hex("program".as_bytes()).unwrap(),
    }]
}

fn release() -> Release {
    Release {
        product: "radixd".into(),
        version: Version::parse("0.4.1").unwrap(),
        commit: "a".repeat(40),
    }
}

fn signed(statement: Statement) -> SignedStatement {
    let signatures = vec![sign(1, 2, statement.digest(), DAPP, ORIGIN)];
    SignedStatement {
        statement,
        signatures,
    }
}

#[test]
fn a_signed_release_is_accepted_and_says_which_one_it_is() {
    let signed = signed(release().statement(files()).unwrap());
    let read = SignedStatement::from_value(&signed.to_value()).unwrap();
    let (found, verified) = verify(&read, "radixd", &[trust(2, &[1], 1)]).unwrap();
    assert_eq!(found, release());
    assert_eq!(verified.accounts.len(), 1);
    assert!(read
        .statement
        .check("radixd-x86_64.tar.gz", "program".as_bytes())
        .is_ok());
}

#[test]
fn another_product_another_signer_or_another_purpose_is_refused() {
    let trusts = [trust(2, &[1], 1)];
    let good = signed(release().statement(files()).unwrap());
    assert_eq!(
        verify(&good, "pamauthority", &trusts),
        Err(Refusal::Release(ReleaseError::Product("radixd".into())))
    );
    assert_eq!(
        verify(&good, "radixd", &[trust(2, &[2], 1)]),
        Err(Refusal::Signers { signed: 0, needed: 1 })
    );
    let details = good.statement.details().clone();
    let document = signed(Statement::new("document", files(), details).unwrap());
    assert_eq!(
        verify(&document, "radixd", &trusts),
        Err(Refusal::Purpose("document".into()))
    );
}

/// Raising the version of a signed release breaks its signature.
#[test]
fn a_release_cannot_be_relabelled() {
    let mut value = signed(release().statement(files()).unwrap()).to_value();
    value["statement"]["details"]["version"] = Value::from("9.0.0");
    let changed = SignedStatement::from_value(&value).unwrap();
    assert_eq!(Release::of(&changed.statement).unwrap().version.major, 9);
    assert_eq!(
        verify(&changed, "radixd", &[trust(2, &[1], 1)]),
        Err(Refusal::Signers { signed: 0, needed: 1 })
    );
}

#[test]
fn details_that_do_not_say_which_release_are_refused() {
    let good = release().statement(files()).unwrap().details().clone();
    let with = |key: &str, value: Value| {
        let mut details = good.clone();
        details.insert(key.into(), value);
        Release::of(&Statement::new(PURPOSE, files(), details).unwrap())
    };
    for refused in [
        with("version", Value::from("v0.4.1")),
        with("version", Value::from(4)),
        with("commit", Value::from("A".repeat(40))),
        with("commit", Value::from("a".repeat(41))),
        with("product", Value::from("Radixd")),
        with("channel", Value::from("beta")),
        Release::of(&Statement::new(PURPOSE, files(), Map::new()).unwrap()),
    ] {
        assert_eq!(refused, Err(Refusal::Release(ReleaseError::Details)));
    }
    assert!(with("commit", Value::from("a".repeat(64))).is_ok());
}

#[test]
fn a_release_that_could_not_be_read_back_is_not_made() {
    let wrong = Release {
        commit: "main".into(),
        ..release()
    };
    assert_eq!(
        wrong.statement(files()),
        Err(Refusal::Release(ReleaseError::Details))
    );
    assert_eq!(
        release().statement(Vec::new()),
        Err(Refusal::Statement(StatementError::FileCount(0)))
    );
}

#[test]
fn a_version_has_one_spelling() {
    for good in ["0.0.0", "1.4.0", "10.20.4294967295"] {
        assert_eq!(Version::parse(good).unwrap().to_string(), good);
    }
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "v1.2.3",
        "01.2.3",
        "1.2.03",
        "1..3",
        "1.2.+3",
        "1.2.4294967296",
        " 1.2.3",
    ] {
        assert_eq!(Version::parse(bad), None, "{bad}");
    }
    assert!(Version::parse("0.10.0") > Version::parse("0.9.9"));
}

#[test]
fn going_back_needs_to_be_asked_for_and_only_one_step() {
    let v = |text: &str| Version::parse(text).unwrap();
    let (installed, previous) = (Some(v("2.0.0")), Some(v("1.5.0")));
    assert_eq!(may_install(v("1.0.0"), None, None, false), Ok(Install::First));
    assert_eq!(
        may_install(v("2.0.1"), installed, previous, false),
        Ok(Install::Newer)
    );
    assert_eq!(
        may_install(v("2.0.0"), installed, previous, false),
        Ok(Install::Same)
    );
    assert_eq!(
        may_install(v("1.5.0"), installed, previous, false),
        Err(InstallRefusal::Older)
    );
    assert_eq!(
        may_install(v("1.5.0"), installed, previous, true),
        Ok(Install::Rollback)
    );
    assert_eq!(
        may_install(v("1.4.0"), installed, previous, true),
        Err(InstallRefusal::NotThePrevious)
    );
    assert_eq!(
        may_install(v("1.4.0"), installed, None, true),
        Err(InstallRefusal::NotThePrevious)
    );
}

/// The complete example of `docs/SPEC.md`, whose digest was also calculated with `jq` and
/// `sha256sum`.
#[test]
fn the_example_of_the_specification_is_accepted() {
    let text = include_str!("../../tests/vectors/release.json");
    let signed = SignedStatement::from_value(&serde_json::from_str(text).unwrap()).unwrap();
    let digest = "36cd428ff2065795e5cdbb217f6ebef8f22f6ead7a225986b3158b3d58e55892";
    assert_eq!(signed.statement.digest(), digest);
    for spec in [
        include_str!("../../docs/SPEC.md"),
        include_str!("../../docs/SPEC.es.md"),
    ] {
        assert!(spec.contains(digest));
    }
    let (release, verified) = verify(&signed, "example", &[trust(2, &[7], 1)]).unwrap();
    assert_eq!(release.version.to_string(), "1.3.0");
    assert_eq!(verified.accounts.len(), 1);
}
