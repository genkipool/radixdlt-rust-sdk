//! `radix-sign`: see the library.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use radixdlt_connect_auto::WalletConnector;
use radixdlt_connect_types::qr;
use radixdlt_i18n::{tr, Lang};
use radixdlt_sign::release::{Release, Version};
use radixdlt_sign::{SignedFile, Statement};
use radixdlt_sign_cli::files::{self, Expected, SIGNED};
use radixdlt_sign_cli::phone;

/// Signs files with the Radix Wallet on your phone, and checks those signatures.
///
/// Nothing is sent to the ledger and there is no fee.
#[derive(Parser)]
#[command(name = "radix-sign", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pairs a phone: shows the QR to scan with its Radix Wallet
    Pair {
        /// A name for the phone
        #[arg(long, default_value = "phone")]
        name: String,
    },
    /// Signs files
    Files {
        /// What the signature is for, such as `document`. Whoever checks it has to expect the same
        #[arg(long)]
        purpose: String,
        #[command(flatten)]
        sign: Sign,
    },
    /// Signs the files of a software release
    Release {
        /// The program released, such as `radixd`
        #[arg(long)]
        product: String,
        /// Its version, such as `1.2.3`
        #[arg(long = "release", value_name = "VERSION")]
        version: String,
        /// The git commit it was built from, in full
        #[arg(long)]
        commit: String,
        #[command(flatten)]
        sign: Sign,
    },
    /// Checks a signature, and every file it covers
    #[command(group = clap::ArgGroup::new("expected").required(true))]
    Verify {
        /// The purpose it must have been signed for
        #[arg(long, group = "expected")]
        purpose: Option<String>,
        /// The program it must be a release of
        #[arg(long, group = "expected")]
        product: Option<String>,
        /// The accounts whose signature counts
        #[arg(long, value_name = "FILE")]
        trust: PathBuf,
        /// The file with the signature
        #[arg(default_value = SIGNED)]
        signed: PathBuf,
    },
}

#[derive(Args)]
struct Sign {
    /// The accounts whose signature counts. One of them has to sign
    #[arg(long, value_name = "FILE")]
    trust: PathBuf,
    /// The phone to ask, when several are paired
    #[arg(long, value_name = "NAME")]
    phone: Option<String>,
    /// The files to sign, all in the same folder. The signature is written there as `signed.json`
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

fn main() -> ExitCode {
    let done = match Cli::parse().command {
        Command::Pair { name } => pair(&name),
        Command::Files { purpose, sign } => run_sign(&sign, |files| {
            Statement::new(&purpose, files, Default::default()).map_err(|e| e.to_string())
        }),
        Command::Release {
            product,
            version,
            commit,
            sign,
        } => run_sign(&sign, |files| {
            let version = Version::parse(&version).ok_or_else(|| {
                tr!(
                    Lang::detect(),
                    format!("«{version}» is not a version such as 1.2.3"),
                    format!("«{version}» no es una versión como 1.2.3")
                )
            })?;
            let release = Release {
                product,
                version,
                commit,
            };
            release.statement(files).map_err(|e| e.to_string())
        }),
        Command::Verify {
            purpose,
            product,
            trust,
            signed,
        } => {
            let expected = match (&purpose, &product) {
                (Some(purpose), _) => Expected::Purpose(purpose),
                (None, product) => Expected::Product(product.as_deref().unwrap_or_default()),
            };
            verify(&signed, &trust, expected)
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("radix-sign: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `work` with a connector until it ends or the person stops it.
fn with_wallet<T>(
    state: &Path,
    work: impl AsyncFnOnce(&WalletConnector) -> Result<T, String>,
) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let mut wallet = WalletConnector::new();
        // Without the file there is nothing to look after yet, and the connector would complain.
        if state.exists() {
            wallet = wallet.with_state(state);
        }
        let done = wallet.run_until_stopped(work(&wallet)).await;
        done.unwrap_or_else(|| Err(tr!(Lang::detect(), "stopped", "detenido").to_string()))
    })
}

fn pair(name: &str) -> Result<(), String> {
    let lang = Lang::detect();
    let state = phone::state_path()?;
    with_wallet(&state, async |wallet| {
        phone::pair(wallet, &state, name, |text| {
            match qr::render_unicode(&text) {
                Ok(drawn) => println!("{drawn}"),
                Err(e) => eprintln!("{e}"),
            }
            println!(
                "{}",
                tr!(
                    lang,
                    "In the Radix Wallet: Settings › Linked Connectors › Link New Connector.",
                    "En la Radix Wallet: Ajustes › Conectores enlazados › Enlazar nuevo conector."
                )
            );
        })
        .await
    })?;
    println!(
        "{}",
        tr!(lang, format!("Paired: {name}"), format!("Enlazado: {name}"))
    );
    Ok(())
}

fn run_sign(
    sign: &Sign,
    statement: impl FnOnce(Vec<SignedFile>) -> Result<Statement, String>,
) -> Result<(), String> {
    let lang = Lang::detect();
    let trust = files::read_trust(&sign.trust)?;
    let (folder, hashed) = files::hash_files(&sign.files)?;
    let statement = statement(hashed)?;
    println!("{}", tr!(lang, "To sign:", "Para firmar:"));
    print_statement(&statement);
    let state = phone::state_path()?;
    let signed = with_wallet(&state, async |wallet| {
        phone::sign(wallet, &state, sign.phone.as_deref(), statement, &trust, || {
            println!(
                "{}",
                tr!(
                    lang,
                    "Open the Radix Wallet on the phone and choose the account that signs.",
                    "Abre la Radix Wallet en el móvil y elige la cuenta que firma."
                )
            );
        })
        .await
    })?;
    let path = files::write_signed(&folder, &signed)?;
    println!(
        "{}",
        tr!(
            lang,
            format!("Signed: {}", path.display()),
            format!("Firmado: {}", path.display())
        )
    );
    Ok(())
}

fn verify(signed: &Path, trust: &Path, expected: Expected<'_>) -> Result<(), String> {
    let trust = files::read_trust(trust)?;
    let (signed, by) = files::verify(signed, &trust, expected)?;
    print_statement(signed.statement());
    println!(
        "{}",
        tr!(
            Lang::detect(),
            format!(
                "Valid, and the files are the ones signed by {}",
                by.accounts.join(", ")
            ),
            format!(
                "Válida, y los ficheros son los que firmó {}",
                by.accounts.join(", ")
            )
        )
    );
    Ok(())
}

fn print_statement(statement: &Statement) {
    println!("  {}", statement.purpose());
    for (key, value) in statement.details() {
        println!("  {key}: {value}");
    }
    for file in statement.files() {
        println!("  {}  {}", file.sha256, file.name);
    }
}
