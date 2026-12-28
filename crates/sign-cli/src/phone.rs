//! The phone: pairing its Radix Wallet, and asking it to sign.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use radixdlt_connect_auto::{DappContext, Identity, Link, LinkState, Removal, WalletConnector};
use radixdlt_connect_types::{extract_proofs, AccountsWanted, Quantity};
use radixdlt_i18n::{tr, Lang};
use radixdlt_sign::{Signature, SignatureState, SignedStatement, Statement, Trust};
use serde_json::Value;

const PAIRING: Duration = Duration::from_secs(300);
const SIGNING: Duration = Duration::from_secs(300);

/// Where the paired phones are kept: `RADIX_SIGN_HOME`, or a folder of its own in the user's
/// configuration.
///
/// # Errors
/// When the system says no such folder.
pub fn state_path() -> Result<PathBuf, String> {
    let folder = match std::env::var_os("RADIX_SIGN_HOME").filter(|folder| !folder.is_empty()) {
        Some(folder) => PathBuf::from(folder),
        None => dirs::config_dir()
            .ok_or_else(|| {
                tr!(
                    Lang::detect(),
                    "no folder to keep the paired phone in: set RADIX_SIGN_HOME",
                    "no hay carpeta donde guardar el móvil enlazado: define RADIX_SIGN_HOME"
                )
                .to_string()
            })?
            .join("radix-sign"),
    };
    Ok(folder.join("connector.json"))
}

/// Pairs a phone: `show` gets the text of the QR that its Radix Wallet has to scan.
///
/// # Errors
/// Why it was not paired, for a person to read.
pub async fn pair(
    wallet: &WalletConnector,
    state_path: &Path,
    label: &str,
    show: impl FnOnce(String),
) -> Result<(), String> {
    let mut state = if state_path.exists() {
        load(state_path)?
    } else {
        new_state(state_path)?
    };
    if state.all_links().iter().any(|link| named(link, label)) {
        return Err(tr!(
            Lang::detect(),
            format!("there is already a phone called «{label}»: give another --name"),
            format!("ya hay un móvil llamado «{label}»: pon otro --name")
        ));
    }
    let (password, paired) = wallet
        .pair(
            &state.identity.private_key,
            &state.identity.public_key,
            show,
            PAIRING,
        )
        .await
        .map_err(|e| printable(&e.to_string()))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    state.add_or_replace_link(paired.into_link(&password, Some(label.to_string()), now.to_string()));
    save(state_path, &state)
}

/// Removes the phone called `name` from this computer, and tells its Radix Wallet, which then removes
/// the connector too. Whether it was told within `wait`: in a phone that cannot be reached, somebody
/// has to remove it. `known` is called once the phone is known and before it is told.
///
/// # Errors
/// Why it was not removed, for a person to read.
pub async fn unpair(
    wallet: &WalletConnector,
    state_path: &Path,
    name: &str,
    wait: Duration,
    known: impl FnOnce(),
) -> Result<bool, String> {
    let link = choose(state_path, Some(name))?;
    known();
    let removal = wallet
        .clone()
        .with_state(state_path)
        .remove_link(&link.wallet_public_key, wait)
        .await
        .map_err(|e| printable(&e.to_string()))?;
    if removal == Removal::Told {
        return Ok(true);
    }
    // The connector keeps the key of the link to tell the phone later. This program does not stay
    // running to do so.
    let mut state = load(state_path)?;
    state.forget_retired(&link.password);
    save(state_path, &state)?;
    Ok(false)
}

/// Asks the phone to sign `statement` with one of the accounts of `trust`, and returns it signed.
/// `sent` is called once the phone is known and before it is asked.
///
/// # Errors
/// Why there is no signature, for a person to read. One that does not hold, or made by an account
/// that `trust` does not list, is an error too.
pub async fn sign(
    wallet: &WalletConnector,
    state_path: &Path,
    phone: Option<&str>,
    statement: Statement,
    trust: &Trust,
    sent: impl FnOnce(),
) -> Result<SignedStatement, String> {
    let link = choose(state_path, phone)?;
    let context = DappContext::new(trust.network_id, &trust.dapp, &trust.origin);
    let wanted = AccountsWanted {
        quantity: Quantity::Exactly(1),
        challenge: Some(statement.digest().to_string()),
    };
    sent();
    let answer = wallet
        .request_unauthorized(&link, Some(&wanted), None, &context, SIGNING)
        .await
        .map_err(|e| printable(&e.to_string()))?;
    let signature = signature_of(&answer, trust)?;
    let signed = SignedStatement::new(statement, vec![signature]).map_err(|e| e.to_string())?;
    match signed.explain(trust).first() {
        Some(explained) if explained.state == SignatureState::Counted => Ok(signed),
        Some(explained) => Err(explained.to_string()),
        None => Err(no_proof()),
    }
}

fn signature_of(answer: &Value, trust: &Trust) -> Result<Signature, String> {
    let proofs = extract_proofs(answer).map_err(|e| printable(&e.to_string()))?;
    let (account, proof) = proofs.into_iter().next().ok_or_else(no_proof)?;
    let ed25519 = proof.get("curve").and_then(Value::as_str) == Some("curve25519");
    let signed = serde_json::json!({
        "account": account, "dapp": trust.dapp, "origin": trust.origin, "proof": proof,
    });
    let account = printable(&account);
    Signature::from_value(&signed).ok_or_else(|| {
        if ed25519 {
            return no_proof();
        }
        tr!(
            Lang::detect(),
            format!(
                "{account}: only accounts with an Ed25519 key can sign, not those of the Olympia network"
            ),
            format!("{account}: solo pueden firmar las cuentas con clave Ed25519, no las de la red Olympia")
        )
    })
}

/// `text` with what would give orders to the terminal escaped: some of it comes from the phone.
fn printable(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' | '\'' | '\\' => safe.push(c),
            _ => safe.extend(c.escape_debug()),
        }
    }
    safe
}

fn no_proof() -> String {
    tr!(
        Lang::detect(),
        "the wallet answered without a signature",
        "la billetera contestó sin ninguna firma"
    )
    .to_string()
}

fn choose(state_path: &Path, phone: Option<&str>) -> Result<Link, String> {
    let lang = Lang::detect();
    let state = if state_path.exists() {
        Some(load(state_path)?)
    } else {
        None
    };
    let links = state.as_ref().map_or(&[][..], LinkState::all_links);
    let names = || {
        let names: Vec<&str> = links.iter().filter_map(|link| link.label.as_deref()).collect();
        names.join(", ")
    };
    match (phone, links) {
        (_, []) => Err(tr!(
            lang,
            "no phone is paired yet: run `radix-sign pair`",
            "aún no hay ningún móvil enlazado: ejecuta `radix-sign pair`"
        )
        .to_string()),
        (None, [link]) => Ok(link.clone()),
        (None, _) => Err(tr!(
            lang,
            format!("several phones are paired; choose one with --phone: {}", names()),
            format!("hay varios móviles enlazados; elige uno con --phone: {}", names())
        )),
        (Some(name), _) => links
            .iter()
            .find(|link| named(link, name))
            .cloned()
            .ok_or_else(|| {
                tr!(
                    lang,
                    format!("no phone is called «{name}»; there are: {}", names()),
                    format!("ningún móvil se llama «{name}»; hay: {}", names())
                )
            }),
    }
}

fn named(link: &Link, name: &str) -> bool {
    link.label.as_deref() == Some(name)
}

fn new_state(path: &Path) -> Result<LinkState, String> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| e.to_string())?;
    let key = SigningKey::from_bytes(&secret);
    let state = LinkState {
        version: 1,
        identity: Identity {
            private_key: hex::encode(key.to_bytes()),
            public_key: hex::encode(key.verifying_key().to_bytes()),
        },
        link: None,
        links: Vec::new(),
        retired_links: Vec::new(),
    };
    // The file has the keys of the link: nobody else may enter its folder, not even while it is
    // being written.
    if let Some(folder) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(folder)
            .map_err(|e| format!("{}: {e}", folder.display()))?;
    }
    // The folder may have been there before, open to others: the file is never readable by them.
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    file.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    save(path, &state)?;
    Ok(state)
}

fn load(path: &Path) -> Result<LinkState, String> {
    LinkState::load(&path.to_string_lossy()).map_err(|e| {
        tr!(
            Lang::detect(),
            format!("{} cannot be used ({e}). If it is damaged, delete it and pair the phone again with `radix-sign pair`", path.display()),
            format!("no se puede usar {} ({e}). Si está dañado, bórralo y vuelve a enlazar el móvil con `radix-sign pair`", path.display())
        )
    })
}

fn save(path: &Path, state: &LinkState) -> Result<(), String> {
    state.save(&path.to_string_lossy()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_new_state_has_its_own_key() {
        let folder = tempfile::tempdir().unwrap();
        let key = |name: &str| new_state(&folder.path().join(name)).unwrap().identity.private_key;
        assert_ne!(key("a.json"), key("b.json"));
    }

    #[test]
    fn what_the_phone_says_gives_no_orders_to_the_terminal() {
        assert_eq!(printable("no\u{1b}[2J\u{202e}\n"), "no\\u{1b}[2J\\u{202e}\\n");
        assert_eq!(
            printable("la wallet no se conectó: \"it's\""),
            "la wallet no se conectó: \"it's\""
        );
    }
}
