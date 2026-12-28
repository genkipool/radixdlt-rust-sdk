//! The files of a signature: the ones that are signed, the signature itself, and the list of the
//! accounts that count.

use std::fs::File;
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use radixdlt_address::{Address, AddressKind, Network};
use radixdlt_i18n::{tr, Lang};
use radixdlt_sign::release::{self, Version};
use radixdlt_sign::{sha256_hex, SignedFile, SignedStatement, Statement, Trust, Verified};
use serde::Deserialize;

/// The name of the file with the signature, which goes in the folder of the files it covers.
pub const SIGNED: &str = "signed.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    network: u8,
    dapp: String,
    origin: String,
    accounts: Vec<String>,
}

/// Reads whose signature counts, any one of them: `{ "network", "dapp", "origin", "accounts" }`.
///
/// # Errors
/// What is wrong with the file, for a person to read.
pub fn read_trust(path: &Path) -> Result<Trust, String> {
    let text = std::fs::read_to_string(path).map_err(|e| cannot_read(path, &e))?;
    let file: TrustFile = serde_json::from_str(&text).map_err(|e| cannot_read(path, &e))?;
    let network = Network::from_id(file.network).ok_or_else(|| {
        tr!(
            Lang::detect(),
            format!(
                "{}: network {} is not known: use 1 for Mainnet or 2 for Stokenet",
                path.display(),
                file.network
            ),
            format!(
                "{}: la red {} no se conoce: pon 1 para Mainnet o 2 para Stokenet",
                path.display(),
                file.network
            )
        )
    })?;
    if file.accounts.is_empty() {
        return Err(tr!(
            Lang::detect(),
            format!(
                "{}: \"accounts\" is empty: list at least one account that may sign",
                path.display()
            ),
            format!(
                "{}: \"accounts\" está vacío: pon al menos una cuenta que pueda firmar",
                path.display()
            )
        ));
    }
    for account in file.accounts.iter().chain([&file.dapp]) {
        let read = Address::decode(account, &network);
        if !read.is_ok_and(|address| address.kind() == AddressKind::Account) {
            return Err(tr!(
                Lang::detect(),
                format!(
                    "{}: {account:?} is not an account of network {}",
                    path.display(),
                    file.network
                ),
                format!(
                    "{}: {account:?} no es una cuenta de la red {}",
                    path.display(),
                    file.network
                )
            ));
        }
    }
    Ok(Trust {
        network_id: file.network,
        dapp: file.dapp,
        origin: file.origin,
        accounts: file.accounts,
        threshold: NonZeroUsize::MIN,
    })
}

/// The folder where all of `paths` are, and each one's name and SHA-256.
///
/// # Errors
/// When they are not in the same folder, one cannot be read, or one is the signature itself, which
/// is about to be replaced.
pub fn hash_files(paths: &[PathBuf]) -> Result<(PathBuf, Vec<SignedFile>), String> {
    let mut folder: Option<PathBuf> = None;
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        // Without following a link: the name signed is the one that was given.
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = parent.canonicalize().map_err(|e| cannot_read(path, &e))?;
        if *folder.get_or_insert_with(|| parent.clone()) != parent {
            return Err(tr!(
                Lang::detect(),
                "all the files must be in the same folder",
                "todos los ficheros tienen que estar en la misma carpeta"
            )
            .to_string());
        }
        let name = path.file_name().and_then(|name| name.to_str()).ok_or_else(|| {
            tr!(
                Lang::detect(),
                format!("{}: not a file name that can be signed", path.display()),
                format!("{}: ese nombre de fichero no se puede firmar", path.display())
            )
        })?;
        // Some systems do not tell upper and lower case apart: `Signed.json` is the same file there.
        if name.eq_ignore_ascii_case(SIGNED) {
            return Err(tr!(
                Lang::detect(),
                format!("{SIGNED} is where the signature goes: it cannot be one of the files"),
                format!("{SIGNED} es donde se guarda la firma: no puede ser uno de los ficheros")
            ));
        }
        let content = File::open(path).map_err(|e| cannot_read(path, &e))?;
        files.push(SignedFile {
            name: name.to_string(),
            sha256: sha256_hex(content).map_err(|e| cannot_read(path, &e))?,
        });
    }
    Ok((folder.unwrap_or_default(), files))
}

/// Refuses when `folder` already has a signature, unless `replace` says that it may be lost.
///
/// # Errors
/// That there is one, for a person to read.
pub fn may_write(folder: &Path, replace: bool) -> Result<(), String> {
    let path = folder.join(SIGNED);
    if replace || path.symlink_metadata().is_err() {
        return Ok(());
    }
    Err(tr!(
        Lang::detect(),
        format!(
            "{} already exists: move it elsewhere, or use --replace to lose that signature",
            path.display()
        ),
        format!(
            "{} ya existe: muévelo a otro sitio, o usa --replace para perder esa firma",
            path.display()
        )
    ))
}

/// Writes `signed` in `folder`, all at once: a file cut short is never left there.
///
/// # Errors
/// When it cannot be written, when one of its files is no longer the one signed, or when
/// [`may_write`] refuses: files may have changed, or another signature been written, while the phone
/// was asked.
pub fn write_signed(folder: &Path, signed: &SignedStatement, replace: bool) -> Result<PathBuf, String> {
    check_files(folder, signed.statement())?;
    may_write(folder, replace)?;
    let path = folder.join(SIGNED);
    let part = folder.join(format!(".{SIGNED}.{}", std::process::id()));
    let written = File::create(&part)
        .and_then(|mut file| {
            writeln!(file, "{:#}", signed.to_value())?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&part, &path));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&part);
        tr!(
            Lang::detect(),
            format!("{} cannot be written: {e}", path.display()),
            format!("no se puede escribir {}: {e}", path.display())
        )
    })?;
    Ok(path)
}

/// What a signature has to be of.
#[derive(Debug, Clone, Copy)]
pub enum Expected<'a> {
    /// Files signed for this purpose.
    Purpose(&'a str),
    /// A release of this product.
    Release {
        /// The product.
        product: &'a str,
        /// Its version, when it has to be a given one.
        version: Option<Version>,
    },
}

/// Checks the signature at `path`: who signed it, what for, and every file it covers, which must
/// be in the same folder.
///
/// # Errors
/// Why it is refused, for a person to read.
pub fn verify(
    path: &Path,
    trust: &Trust,
    expected: Expected<'_>,
) -> Result<(SignedStatement, Verified), String> {
    let text = std::fs::read_to_string(path).map_err(|e| cannot_read(path, &e))?;
    let value = serde_json::from_str(&text).map_err(|e| cannot_read(path, &e))?;
    let signed = SignedStatement::from_value(&value).map_err(|e| e.to_string())?;
    let trusts = std::slice::from_ref(trust);
    let verified = match expected {
        Expected::Purpose(purpose) => signed.verify(purpose, trusts),
        Expected::Release { product, version } => match release::verify(&signed, product, trusts) {
            Ok((release, _)) if version.is_some_and(|version| version != release.version) => {
                return Err(tr!(
                    Lang::detect(),
                    format!("this is version {}", release.version),
                    format!("esto es la versión {}", release.version)
                ));
            }
            done => done.map(|(_, by)| by),
        },
    }
    .map_err(|refusal| {
        let mut why = refusal.to_string();
        if signed.ignored() > 0 {
            why.push_str(tr!(
                Lang::detect(),
                "\n  some signatures are of a kind that this version of radix-sign does not know",
                "\n  hay firmas de un tipo que esta versión de radix-sign no conoce"
            ));
        }
        for signature in signed.explain(trust) {
            why.push_str(&format!("\n  {signature}"));
        }
        why
    })?;
    check_files(path.parent().unwrap_or(Path::new(".")), signed.statement())?;
    Ok((signed, verified))
}

/// Checks that every file of `statement` is in `folder`, as it was signed.
fn check_files(folder: &Path, statement: &Statement) -> Result<(), String> {
    for file in statement.files() {
        let path = folder.join(&file.name);
        let content = File::open(&path).map_err(|e| cannot_read(&path, &e))?;
        statement.check(&file.name, content).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cannot_read(path: &Path, error: &dyn std::fmt::Display) -> String {
    tr!(
        Lang::detect(),
        format!("{} cannot be read: {error}", path.display()),
        format!("no se puede leer {}: {error}", path.display())
    )
}
