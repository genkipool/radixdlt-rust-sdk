//! The program itself: what it prints, and above all whether it ends with an error.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::Command;

use ed25519_dalek::{Signer, SigningKey};
use radixdlt_address::virtual_account_address;
use radixdlt_rola::signature_message;
use radixdlt_sign::release::{Release, Version};
use radixdlt_sign::{Signature, SignedStatement};
use radixdlt_sign_cli::files::{hash_files, write_signed};
use serde_json::{json, Value};
use tempfile::TempDir;

const ORIGIN: &str = "https://releases.example.org";

fn run(folder: &Path, args: &str) -> (bool, String) {
    run_in("en", folder, args)
}

fn run_in(lang: &str, folder: &Path, args: &str) -> (bool, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_radix-sign"))
        .args(args.split(' '))
        .current_dir(folder)
        .env("RADIX_SIGN_HOME", folder.join("home"))
        .env("RADIXDLT_LANG", lang)
        .output()
        .unwrap();
    let text = [done.stdout, done.stderr].concat();
    (done.status.success(), String::from_utf8(text).unwrap())
}

fn account(key: &SigningKey) -> String {
    virtual_account_address(&hex::encode(key.verifying_key().to_bytes()), 2).unwrap()
}

fn trust(folder: &Path, value: &Value) {
    std::fs::write(folder.join("trust.json"), value.to_string()).unwrap();
}

/// A folder with a release of `example`, signed by a test key, and the list with its account.
fn signed_release() -> TempDir {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("a.txt");
    std::fs::write(&file, "one").unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let account = account(&key);
    trust(
        folder.path(),
        &json!({ "network": 2, "dapp": account, "origin": ORIGIN, "accounts": [account] }),
    );
    let (_, files) = hash_files(&[file]).unwrap();
    let release = Release {
        product: "example".into(),
        version: Version::parse("1.2.3").unwrap(),
        commit: "ab".repeat(20),
    };
    let statement = release.statement(files).unwrap();
    let message = signature_message(statement.digest(), &account, ORIGIN).unwrap();
    let signature = Signature {
        account: account.clone(),
        dapp: account,
        origin: ORIGIN.into(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
        signature: hex::encode(key.sign(&message).to_bytes()),
    };
    let signed = SignedStatement::new(statement, vec![signature]).unwrap();
    write_signed(folder.path(), &signed, false).unwrap();
    folder
}

#[test]
fn verify_ends_with_an_error_unless_everything_matches() {
    let folder = signed_release();
    let verify = |args: &str| run(folder.path(), &format!("verify --trust trust.json {args}"));
    let (ok, text) = verify("--product example");
    assert!(ok && text.contains("1.2.3"), "{text}");
    assert!(verify("--product example --release 1.2.3").0);
    let (ok, text) = verify("--product example --release 1.2.4");
    assert!(!ok && text.contains("this is version 1.2.3"), "{text}");
    assert!(!verify("--purpose release --release 1.2.3").0);
    assert!(!verify("--release 1.2.3").0);
    assert!(!verify("--product another").0);
    let (ok, text) = verify("--product example --release 1.2");
    assert!(!ok && text.contains("«1.2»"), "{text}");
    assert!(!verify("--purpose document").0);
    assert!(!run(folder.path(), "verify --trust trust.json").0);
    std::fs::write(folder.path().join("a.txt"), "changed").unwrap();
    assert!(!verify("--product example").0);
}

#[test]
fn a_signature_of_an_unknown_kind_is_named_in_the_error() {
    let folder = signed_release();
    let path = folder.path().join("signed.json");
    let mut signed: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    signed["signatures"][0]["proof"]["curve"] = json!("another");
    std::fs::write(&path, signed.to_string()).unwrap();
    let (ok, text) = run(folder.path(), "verify --trust trust.json --product example");
    assert!(!ok && text.contains("does not know"), "{text}");
}

#[test]
fn a_refusal_says_what_is_wrong_with_each_signature() {
    let folder = signed_release();
    let signer = account(&SigningKey::from_bytes(&[7; 32]));
    let other = account(&SigningKey::from_bytes(&[8; 32]));
    let list = json!({ "network": 2, "dapp": signer, "origin": ORIGIN, "accounts": [other] });
    trust(folder.path(), &list);
    let (ok, text) = run(folder.path(), "verify --trust trust.json --product example");
    assert!(
        !ok && text.contains(&format!("{signer}: not a trusted account")),
        "{text}"
    );
}

#[test]
fn a_list_that_nobody_could_sign_for_is_refused() {
    let folder = signed_release();
    let good = account(&SigningKey::from_bytes(&[7; 32]));
    let mainnet = "account_rdx128y6j78mt0aqv6372evz28hrxp8mn06ccddkr7xppc88hyvynvjdwr";
    let not_an_account = "resource_tdx_2_1tknxxxxxxxxxradxrdxxxxxxxxx009923554798xxxxxxxxxtfd2jc";
    for (network, dapp, accounts, says) in [
        (3, good.as_str(), vec![good.as_str()], "network 3"),
        (2, good.as_str(), vec![], "is empty"),
        (2, good.as_str(), vec![mainnet], mainnet),
        (2, mainnet, vec![good.as_str()], mainnet),
        (2, good.as_str(), vec![not_an_account], not_an_account),
    ] {
        trust(
            folder.path(),
            &json!({ "network": network, "dapp": dapp, "origin": ORIGIN, "accounts": accounts }),
        );
        let (ok, text) = run(folder.path(), "verify --trust trust.json --product example");
        assert!(!ok && text.contains(says), "{text}");
    }
    let extra = json!({ "network": 2, "dapp": good, "origin": ORIGIN, "accounts": [good], "threshold": 2 });
    trust(folder.path(), &extra);
    let (ok, text) = run(folder.path(), "verify --trust trust.json --product example");
    assert!(!ok && text.contains("threshold"), "{text}");
}

#[test]
fn signing_says_what_is_wrong_before_asking_the_phone() {
    let folder = signed_release();
    let sign = |args: &str| {
        let (ok, text) = run(folder.path(), &format!("{args} --trust trust.json a.txt"));
        assert!(!ok);
        text
    };
    let release = |product: &str, commit: &str| {
        sign(&format!(
            "release --replace --product {product} --release 1.2.3 --commit {commit}"
        ))
    };
    assert!(release("Example", &"ab".repeat(20)).contains("«Example»"));
    assert!(release("example", "abc1234").contains("«abc1234»"));
    assert!(release("example", &"AB".repeat(20)).contains("is not a full git commit"));
    assert!(sign("files --purpose release --replace").contains("radix-sign release"));
    assert!(sign("files --purpose document").contains("--replace"));
    assert!(sign("files --purpose document --replace").contains("radix-sign pair"));

    let link = |label: &str| json!({ "password": "00".repeat(32), "walletPublicKey": label, "label": label });
    let state = json!({ "version": 1, "identity": { "privateKey": "00", "publicKey": "00" }, "links": [link("mine"), link("other")] });
    std::fs::create_dir(folder.path().join("home")).unwrap();
    let kept = folder.path().join("home/connector.json");
    std::fs::write(&kept, state.to_string()).unwrap();
    let ask = "files --purpose document --replace";
    assert!(sign(ask).contains("mine, other"));
    assert!(sign(&format!("{ask} --phone nobody")).contains("«nobody»"));
    let (ok, text) = run(folder.path(), "unpair --name nobody");
    assert!(!ok && text.contains("«nobody»"), "{text}");
    let escaped = sign(&format!("{ask} --phone \u{1b}[2J"));
    assert!(escaped.contains("«\\u{1b}[2J»"), "{escaped}");
    std::fs::write(&kept, "{").unwrap();
    assert!(sign(ask).contains("delete it"));
}

#[test]
fn a_signature_written_while_the_phone_was_asked_is_not_lost() {
    let folder = signed_release();
    let text = std::fs::read_to_string(folder.path().join("signed.json")).unwrap();
    let signed = SignedStatement::from_value(&serde_json::from_str(&text).unwrap()).unwrap();
    let refused = write_signed(folder.path(), &signed, false).unwrap_err();
    assert!(refused.contains("--replace"), "{refused}");
    write_signed(folder.path(), &signed, true).unwrap();
}

#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_written_leaves_nothing_behind() {
    let folder = signed_release();
    let text = std::fs::read_to_string(folder.path().join("signed.json")).unwrap();
    let signed = SignedStatement::from_value(&serde_json::from_str(&text).unwrap()).unwrap();
    let to = folder.path().join("to");
    std::fs::create_dir_all(to.join("signed.json")).unwrap();
    std::fs::copy(folder.path().join("a.txt"), to.join("a.txt")).unwrap();
    let refused = write_signed(&to, &signed, true).unwrap_err();
    assert!(refused.contains("signed.json"), "{refused}");
    assert_eq!(std::fs::read_dir(&to).unwrap().count(), 2);
}

#[test]
fn the_help_and_the_errors_of_the_command_line_are_in_spanish_too() {
    let folder = tempfile::tempdir().unwrap();
    let spanish = |args: &str| run_in("es", folder.path(), args);
    for command in ["pair", "unpair", "files", "release", "verify", "help"] {
        let (ok, text) = spanish(&format!("help {command}"));
        assert!(ok && text.contains("Uso: radix-sign"), "{text}");
        for english in ["Usage", "Options", "OPTIONS", "Print", "default:", "Arguments"] {
            assert!(!text.contains(english), "{text}");
        }
    }
    for (args, says) in [
        ("pear", "no existe la orden «pear»"),
        ("pair --nme x", "no se conoce la opción --nme"),
        ("verify --trust t --purpose a signed.json b", "sobra «b»"),
        (
            "files --purpose d --trust t --replace=yes a",
            "--replace no lleva ningún valor",
        ),
        ("files --trust t a", "falta --purpose"),
        ("verify --trust", "falta el valor de --trust"),
        (
            "verify --trust t --purpose a --product b",
            "no se puede usar con --product",
        ),
        ("pair --name a --name b", "solo se puede poner una vez"),
    ] {
        let (ok, text) = spanish(args);
        assert!(!ok && text.contains(says), "{text}");
    }
    assert!(run(folder.path(), "help pair")
        .1
        .contains("Usage: radix-sign pair"));
}

#[test]
fn both_languages_end_in_the_same_way() {
    let folder = tempfile::tempdir().unwrap();
    let ends = |lang: &str, args: &[&str]| {
        let done = Command::new(env!("CARGO_BIN_EXE_radix-sign"))
            .args(args)
            .env("RADIX_SIGN_HOME", folder.path())
            .env("RADIXDLT_LANG", lang)
            .output()
            .unwrap();
        let said = String::from_utf8([&done.stdout[..], &done.stderr].concat()).unwrap();
        let where_said = (done.stdout.is_empty(), done.stderr.is_empty());
        ((done.status.code(), where_said), said)
    };
    for (args, says) in [
        (&[][..], "<ORDEN>"),
        (&["--version"], env!("CARGO_PKG_VERSION")),
        (&["--help"], "Órdenes:"),
        (&["files", "-h"], "con más detalle: `--help`"),
        (&["files", "--help"], "\"network\": 1"),
        (&["files", "--help"], "--purpose <PARA_QUÉ>"),
        (&["pear"], "no existe la orden"),
        (&["files"], "falta"),
    ] {
        let (spanish, said) = ends("es", args);
        assert_eq!(spanish, ends("en", args).0, "{args:?}");
        assert!(said.contains(says), "{said}");
    }
}
