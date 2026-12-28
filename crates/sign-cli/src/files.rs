//! The files of a signature: the ones that are signed, the signature itself, and the list of the
//! accounts that count.

use std::fs::File;
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use radixdlt_i18n::{tr, Lang};
use radixdlt_sign::{release, sha256_hex, SignedFile, SignedStatement, Trust, Verified};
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
        if name == SIGNED {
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

/// Writes `signed` in `folder`, all at once: a file cut short is never left there.
///
/// # Errors
/// When it cannot be written.
pub fn write_signed(folder: &Path, signed: &SignedStatement) -> Result<PathBuf, String> {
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
    Product(&'a str),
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
        Expected::Product(product) => release::verify(&signed, product, trusts).map(|(_, by)| by),
    }
    .map_err(|refusal| {
        let mut why = refusal.to_string();
        for signature in signed.explain(trust) {
            why.push_str(&format!("\n  {signature}"));
        }
        why
    })?;
    let folder = path.parent().unwrap_or(Path::new("."));
    for file in signed.statement().files() {
        let path = folder.join(&file.name);
        let content = File::open(&path).map_err(|e| cannot_read(&path, &e))?;
        signed
            .statement()
            .check(&file.name, content)
            .map_err(|e| e.to_string())?;
    }
    Ok((signed, verified))
}

fn cannot_read(path: &Path, error: &dyn std::fmt::Display) -> String {
    tr!(
        Lang::detect(),
        format!("{} cannot be read: {error}", path.display()),
        format!("no se puede leer {}: {error}", path.display())
    )
}
