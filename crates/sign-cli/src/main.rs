//! `radix-sign`: see the library.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use radixdlt_connect_auto::WalletConnector;
use radixdlt_connect_types::qr;
use radixdlt_i18n::{tr, Lang};
use radixdlt_sign::release::{self, Release, Version};
use radixdlt_sign::{purpose_holds, SignedFile, Statement};
use radixdlt_sign_cli::files::{self, Expected, SIGNED};
use radixdlt_sign_cli::phone;

mod spanish;

/// How long a phone is given to hear that it was removed: one whose wallet is open needs a second or
/// two.
const TELLING: Duration = Duration::from_secs(20);

const TRUST_HELP: &str = "\
The accounts whose signature counts, any one of them, in a JSON file:

{ \"network\": 1, \"dapp\": \"account_rdx…\", \"origin\": \"https://…\", \"accounts\": [\"account_rdx…\"] }

The README explains each value:
https://github.com/genkipool/radixdlt-rust-sdk/tree/main/crates/sign-cli";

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
    /// Removes a paired phone
    Unpair {
        /// The name it was paired with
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
        /// The version it must be, such as `1.2.3`. Without it, any version is accepted
        #[arg(long = "release", value_name = "VERSION", conflicts_with = "purpose")]
        version: Option<String>,
        /// The accounts whose signature counts
        #[arg(long, value_name = "FILE", long_help = TRUST_HELP)]
        trust: PathBuf,
        /// The file with the signature
        #[arg(default_value = SIGNED)]
        signed: PathBuf,
    },
}

#[derive(Args)]
struct Sign {
    /// The accounts whose signature counts. One of them has to sign
    #[arg(long, value_name = "FILE", long_help = TRUST_HELP)]
    trust: PathBuf,
    /// Replaces the `signed.json` that is already there, whose signature is lost
    #[arg(long)]
    replace: bool,
    /// The phone to ask, when several are paired
    #[arg(long, value_name = "NAME")]
    phone: Option<String>,
    /// The files to sign, all in the same folder. The signature is written there as `signed.json`
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

fn main() -> ExitCode {
    let done = match read_command_line().command {
        Command::Pair { name } => pair(&name),
        Command::Unpair { name } => unpair(&name),
        Command::Files { purpose, sign } => run_sign(&sign, |files| {
            if purpose == release::PURPOSE {
                return Err(tr!(
                    Lang::detect(),
                    "to sign a release, use `radix-sign release`",
                    "para firmar una versión, usa `radix-sign release`"
                )
                .to_string());
            }
            Statement::new(&purpose, files, Default::default()).map_err(|e| e.to_string())
        }),
        Command::Release {
            product,
            version,
            commit,
            sign,
        } => run_sign(&sign, |files| {
            let version = read_version(&version)?;
            if !purpose_holds(&product) {
                return Err(tr!(
                    Lang::detect(),
                    format!(
                        "the product «{product}» is not a word of lower-case letters, digits and hyphens"
                    ),
                    format!("el producto «{product}» no es una palabra de minúsculas, cifras y guiones")
                ));
            }
            if ![40, 64].contains(&commit.len())
                || !commit.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(tr!(
                    Lang::detect(),
                    format!("«{commit}» is not a full git commit: `git rev-parse HEAD` prints it"),
                    format!("«{commit}» no es un commit de git completo: `git rev-parse HEAD` lo muestra")
                ));
            }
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
            version,
            trust,
            signed,
        } => version
            .as_deref()
            .map(read_version)
            .transpose()
            .and_then(|version| {
                let expected = match &purpose {
                    Some(purpose) => Expected::Purpose(purpose),
                    // Without a purpose there is always a product: clap asks for one of the two.
                    None => Expected::Release {
                        product: product.as_deref().unwrap_or_default(),
                        version,
                    },
                };
                verify(&signed, &trust, expected)
            }),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("radix-sign: {why}");
            ExitCode::FAILURE
        }
    }
}

/// What was typed. It ends the program when it is wrong, or when it asks for the help or the version.
fn read_command_line() -> Cli {
    if Lang::detect() != Lang::Es {
        return Cli::parse();
    }
    let read = spanish::translate(Cli::command())
        .try_get_matches()
        .and_then(|typed| Cli::from_arg_matches(&typed));
    read.unwrap_or_else(|error| match spanish::explain(&error) {
        Some(why) => {
            eprintln!("{why}");
            std::process::exit(error.exit_code())
        }
        None => error.exit(),
    })
}

fn read_version(text: &str) -> Result<Version, String> {
    Version::parse(text).ok_or_else(|| {
        tr!(
            Lang::detect(),
            format!("«{text}» is not a version such as 1.2.3"),
            format!("«{text}» no es una versión como 1.2.3")
        )
    })
}

/// Runs `work` with a connector until it ends or the person stops it. Its error can be printed: the
/// text that came from the phone is escaped.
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
            .map_err(|why| printable(&why))
    })
}

/// `text` with what would give orders to the terminal escaped.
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
                    "En la Radix Wallet, que está en inglés: Settings › Linked Connectors › Link New Connector."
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

fn unpair(name: &str) -> Result<(), String> {
    let lang = Lang::detect();
    let state = phone::state_path()?;
    let told = with_wallet(&state, async |wallet| {
        phone::unpair(wallet, &state, name, TELLING, || {
            println!(
                "{}",
                tr!(
                    lang,
                    "The program now tells the phone that it was removed from this computer: 20 seconds at most. If you have the phone, open its Radix Wallet so that the notice arrives.",
                    "El programa avisa ahora al móvil de que se ha quitado de este equipo: 20 segundos como mucho. Si tienes el móvil, abre su Radix Wallet para que llegue el aviso."
                )
            );
        })
        .await
    })?;
    println!(
        "{}",
        match told {
            true => tr!(
                lang,
                format!("Removed from this computer: {name}. If its Radix Wallet still shows the connector, remove it there (Settings › Linked Connectors)."),
                format!("Quitado de este equipo: {name}. Si su Radix Wallet aún muestra el conector, quítalo allí (Settings › Linked Connectors).")
            ),
            false => tr!(
                lang,
                format!("Removed from this computer: {name}. The phone did not answer: if you still have it, remove the connector in its Radix Wallet (Settings › Linked Connectors)."),
                format!("Quitado de este equipo: {name}. El móvil no contestó: si aún lo tienes, quita el conector en su Radix Wallet (Settings › Linked Connectors).")
            ),
        }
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
    files::may_write(&folder, sign.replace)?;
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
                    "Open the Radix Wallet on the phone and choose the account that signs. You have five minutes.",
                    "Abre la Radix Wallet en el móvil y elige la cuenta que firma. Tienes cinco minutos."
                )
            );
        })
        .await
    })?;
    let path = files::write_signed(&folder, &signed, sign.replace)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything the help shows of `command` and of the commands in it.
    fn shown(command: &clap::Command, all: &mut Vec<String>) {
        let texts = |a: &clap::Arg| [a.get_help().cloned(), a.get_long_help().cloned()];
        let abouts = [command.get_about().cloned(), command.get_long_about().cloned()];
        let args = command.get_arguments().flat_map(texts);
        all.extend(
            abouts
                .into_iter()
                .chain(args)
                .flatten()
                .map(|text| text.to_string()),
        );
        for inner in command.get_subcommands() {
            shown(inner, all);
        }
    }

    #[test]
    fn no_text_of_the_help_is_left_in_english() {
        let mut command = Cli::command();
        command.build();
        let (mut english, mut translated) = (Vec::new(), Vec::new());
        shown(&command, &mut english);
        shown(&spanish::translate(Cli::command()), &mut translated);
        assert!(english.len() > 20);
        for text in &translated {
            assert!(!english.contains(text), "{text}");
        }
    }

    #[test]
    fn what_is_printed_gives_no_orders_to_the_terminal() {
        assert_eq!(printable("no\u{1b}[2J\u{202e}\n"), "no\\u{1b}[2J\\u{202e}\\n");
        assert_eq!(
            printable("la wallet no se conectó: \"it's\""),
            "la wallet no se conectó: \"it's\""
        );
    }
}
