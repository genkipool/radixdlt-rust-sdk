//! Pairing, signing and checking, against a simulated Radix Wallet over a real iroh relay in this
//! process.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../connect-iroh/tests/support/mod.rs"]
mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use radixdlt_connect_auto::{MobileWalletConnector, WalletConnector, WebrtcConnector};
use radixdlt_sign::release::{Release, Version};
use radixdlt_sign::Trust;
use radixdlt_sign_cli::files::{hash_files, read_trust, verify, write_signed, Expected};
use radixdlt_sign_cli::phone::{pair, sign};
use serde_json::json;
use support::*;
use tempfile::TempDir;

async fn connector(relay: &LocalRelay, folder: &Path) -> WalletConnector {
    // A signaling server that nobody answers at: iroh carries everything.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    WalletConnector::new()
        .with_webrtc(
            WebrtcConnector::new()
                .with_ice_servers(Vec::new())
                .with_signaling_base(format!("ws://{}", listener.local_addr().unwrap())),
        )
        .with_iroh(
            MobileWalletConnector::new()
                .with_relay_url(&relay.url)
                .unwrap()
                .with_link_lock_dir(folder.join("links")),
        )
}

/// A phone paired with this machine, and two files to sign.
struct Setup {
    relay: LocalRelay,
    folder: TempDir,
    phone: Arc<SimWallet>,
    password: Vec<u8>,
    connector: WalletConnector,
}

impl Setup {
    async fn new() -> Setup {
        let relay = LocalRelay::start().await;
        let folder = tempfile::tempdir().unwrap();
        let connector = connector(&relay, folder.path()).await;
        let phone = Arc::new(SimWallet::default());
        let (send, receive) = tokio::sync::oneshot::channel();
        let state = folder.path().join("home/connector.json");
        let show = |text| send.send(text).unwrap();
        let scan = async {
            let qr: String = receive.await.unwrap();
            phone.scan_and_link(&qr, &relay.url, LinkSignature::Valid).await
        };
        let (paired, password) = tokio::join!(pair(&connector, &state, "mine", show), scan);
        paired.unwrap();
        std::fs::write(folder.path().join("a.txt"), "one").unwrap();
        std::fs::write(folder.path().join("b.txt"), "two").unwrap();
        Setup {
            relay,
            folder,
            phone,
            password,
            connector,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn trust(&self, account: &str) -> Trust {
        let text = json!({ "network": 2, "dapp": ctx().dapp_definition, "origin": ctx().origin, "accounts": [account] });
        std::fs::write(self.path("trust.json"), text.to_string()).unwrap();
        read_trust(&self.path("trust.json")).unwrap()
    }

    /// Asks the phone, which answers with `handler`, to sign both files as a release.
    async fn sign(&self, trust: &Trust, handler: Handler) -> Result<PathBuf, String> {
        let running = self.phone.connect(&self.password, &self.relay.url, handler).await;
        let (folder, files) = hash_files(&[self.path("a.txt"), self.path("b.txt")]).unwrap();
        let release = Release {
            product: "example".into(),
            version: Version::parse("1.2.3").unwrap(),
            commit: "ab".repeat(20),
        };
        let state = self.path("home/connector.json");
        let statement = release.statement(files).unwrap();
        let signed = sign(&self.connector, &state, None, statement, trust, || ()).await;
        running.close().await;
        write_signed(&folder, &signed?)
    }
}

#[tokio::test]
async fn a_release_is_signed_on_the_phone_and_then_checked() {
    let setup = Setup::new().await;
    let account = setup.phone.account_address();
    let trust = setup.trust(&account);
    let signed = setup.sign(&trust, answers_rola()).await.unwrap();

    let (_, by) = verify(&signed, &trust, Expected::Product("example")).unwrap();
    assert_eq!(by.accounts, [account]);
    verify(&signed, &trust, Expected::Product("another")).unwrap_err();
    verify(&signed, &trust, Expected::Purpose("document")).unwrap_err();
    let other = setup.trust(&SimWallet::default().account_address());
    verify(&signed, &other, Expected::Product("example")).unwrap_err();

    std::fs::write(setup.path("b.txt"), "changed").unwrap();
    verify(&signed, &trust, Expected::Product("example")).unwrap_err();
    std::fs::remove_file(setup.path("b.txt")).unwrap();
    verify(&signed, &trust, Expected::Product("example")).unwrap_err();
}

#[tokio::test]
async fn nothing_is_written_when_the_account_is_not_one_of_the_list() {
    let setup = Setup::new().await;
    let trust = setup.trust(&SimWallet::default().account_address());
    let refused = setup.sign(&trust, answers_rola()).await.unwrap_err();
    assert!(refused.contains(&setup.phone.account_address()), "{refused}");
    assert!(!setup.path("signed.json").exists());
}

#[tokio::test]
async fn nothing_is_written_when_the_signature_is_of_something_else() {
    let setup = Setup::new().await;
    let trust = setup.trust(&setup.phone.account_address());
    let of_something_else: Handler = Arc::new(|wallet: &SimWallet, request| {
        let mut other = request.clone();
        other["items"]["oneTimeAccounts"]["challenge"] = json!(challenge());
        Reply::Now(wallet.rola_answer(&other))
    });
    setup.sign(&trust, of_something_else).await.unwrap_err();
    assert!(!setup.path("signed.json").exists());
}

#[tokio::test]
async fn nothing_is_written_when_the_person_says_no() {
    let setup = Setup::new().await;
    let trust = setup.trust(&setup.phone.account_address());
    let no: Handler = Arc::new(|_: &SimWallet, request| {
        Reply::Now(
            json!({ "discriminator": "failure", "interactionId": request["interactionId"], "error": "rejectedByUser" }),
        )
    });
    setup.sign(&trust, no).await.unwrap_err();
    assert!(!setup.path("signed.json").exists());
}

#[tokio::test]
async fn a_second_phone_needs_another_name_and_then_has_to_be_chosen() {
    let setup = Setup::new().await;
    let state = setup.path("home/connector.json");
    let refused = pair(&setup.connector, &state, "mine", |_| panic!("no QR is shown")).await;
    assert!(refused.unwrap_err().contains("mine"));

    let mut links: serde_json::Value = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
    let mut second = links["links"][0].clone();
    second["label"] = json!("other");
    links["links"].as_array_mut().unwrap().push(second);
    std::fs::write(&state, links.to_string()).unwrap();
    let trust = setup.trust(&setup.phone.account_address());
    let refused = setup.sign(&trust, never_answers()).await.unwrap_err();
    assert!(refused.contains("mine, other"), "{refused}");
}

#[test]
fn files_that_cannot_be_signed_together_are_refused() {
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name);
    std::fs::create_dir(path("sub")).unwrap();
    for name in ["a", "sub/b", "signed.json"] {
        std::fs::write(path(name), "x").unwrap();
    }
    hash_files(&[path("a"), path("sub/b")]).unwrap_err();
    hash_files(&[path("a"), path("signed.json")]).unwrap_err();
    hash_files(&[path("missing")]).unwrap_err();
    assert_eq!(hash_files(&[path("a")]).unwrap().1.len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn only_the_user_can_read_the_keys_of_the_link() {
    use std::os::unix::fs::PermissionsExt;
    let setup = Setup::new().await;
    let mode = |path: &str| std::fs::metadata(setup.path(path)).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("home"), mode("home/connector.json")), (0o700, 0o600));
}
