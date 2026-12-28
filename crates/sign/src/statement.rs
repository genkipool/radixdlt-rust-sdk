//! What is signed: files, and what the signature is for.
//!
//! ```json
//! { "v": 1, "kind": "radixdlt-sign", "purpose": "document",
//!   "files": [{ "name": "contract.pdf", "sha256": "…" }], "details": {} }
//! ```
//!
//! Nothing else and nothing loose: a value with one more key, files out of order or an upper-case
//! hash is not a statement. So a statement has one spelling, and one digest.

use std::io::{self, Read};

use radixdlt_i18n::{tr, Lang};
use radixdlt_rola::canonical_json;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::hash::{is_lower_hex, sha256_hex};

const KIND: &str = "radixdlt-sign";
/// What the digested bytes start with, so they can never be read as anything else.
const DOMAIN: &str = "radixdlt-sign/v1|";

/// The most files a statement lists.
pub const MAX_FILES: usize = 256;
/// The longest file name, in bytes.
pub const MAX_NAME: usize = 200;
/// The most bytes [`Statement::details`] takes as canonical JSON.
pub const MAX_DETAILS: usize = 16 * 1024;

/// A file a statement lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFile {
    /// Its name, or its path under the folder the files are in ([`file_name_holds`]).
    pub name: String,
    /// Its SHA-256, in lower-case hex ([`sha256_hex`]).
    pub sha256: String,
}

/// Files, and what signing them is for. Every one that exists holds the rules of the format.
#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    purpose: String,
    files: Vec<SignedFile>,
    details: Map<String, Value>,
    digest: String,
}

/// Why something is not a [`Statement`]. `Display` is localized to the system language.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementError {
    /// The JSON does not have the shape of a statement.
    Shape,
    /// The purpose is not a word in lower case ([`purpose_holds`]).
    Purpose(String),
    /// There are no files, or more than [`MAX_FILES`].
    FileCount(usize),
    /// A file name is not allowed ([`file_name_holds`]).
    FileName(String),
    /// A file's hash is not a SHA-256 in lower-case hex.
    FileHash(String),
    /// A file is listed twice, or the files are not in order.
    FileOrder(String),
    /// The details are longer than [`MAX_DETAILS`] or hold a number that is not an integer.
    Details,
}

impl std::fmt::Display for StatementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        let msg = match self {
            StatementError::Shape => tr!(
                lang,
                "this JSON is not a signed statement of radixdlt-sign".to_string(),
                "este JSON no es una declaración de radixdlt-sign".to_string()
            ),
            StatementError::Purpose(p) => tr!(
                lang,
                format!("the purpose «{p}» is not a word of lower-case letters, digits and hyphens"),
                format!("el propósito «{p}» no es una palabra de minúsculas, cifras y guiones")
            ),
            StatementError::FileCount(n) => tr!(
                lang,
                format!("{n} files: a statement lists from 1 to {MAX_FILES}"),
                format!("{n} ficheros: una declaración lleva de 1 a {MAX_FILES}")
            ),
            StatementError::FileName(n) => tr!(
                lang,
                format!("the file name «{n}» is not allowed"),
                format!("el nombre de fichero «{n}» no está permitido")
            ),
            StatementError::FileHash(n) => tr!(
                lang,
                format!("the hash of «{n}» is not a SHA-256 in lower-case hex"),
                format!("la huella de «{n}» no es un SHA-256 en hexadecimal y minúsculas")
            ),
            StatementError::FileOrder(n) => tr!(
                lang,
                format!("«{n}» is listed twice or out of order"),
                format!("«{n}» aparece dos veces o fuera de orden")
            ),
            StatementError::Details => tr!(
                lang,
                format!("the details take more than {MAX_DETAILS} bytes or hold a number with decimals"),
                format!("los detalles ocupan más de {MAX_DETAILS} bytes o tienen un número con decimales")
            ),
        };
        f.write_str(&msg)
    }
}

impl std::error::Error for StatementError {}

/// Why a file is not the one that was signed. `Display` is localized to the system language.
#[derive(Debug)]
#[non_exhaustive]
pub enum FileError {
    /// The statement does not list a file with this name.
    NotListed(String),
    /// The file's content is not what was signed.
    Different(String),
    /// The file could not be read.
    Read(io::Error),
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        let msg = match self {
            FileError::NotListed(n) => tr!(
                lang,
                format!("«{n}» is not among the signed files"),
                format!("«{n}» no está entre los ficheros firmados")
            ),
            FileError::Different(n) => tr!(
                lang,
                format!("the content of «{n}» is not what was signed"),
                format!("el contenido de «{n}» no es el que se firmó")
            ),
            FileError::Read(e) => tr!(
                lang,
                format!("the file cannot be read: {e}"),
                format!("no se puede leer el fichero: {e}")
            ),
        };
        f.write_str(&msg)
    }
}

impl std::error::Error for FileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FileError::Read(e) => Some(e),
            _ => None,
        }
    }
}

/// Whether `text` can be a purpose: a lower-case letter, then up to 63 lower-case letters, digits
/// and hyphens (`release`, `document`).
#[must_use]
pub fn purpose_holds(text: &str) -> bool {
    text.len() <= 64
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `name` can be a file of a statement: names joined by `/`, none of them starting with a
/// dot, without control characters, `\` or `:`, at most [`MAX_NAME`] bytes. So it never leaves the
/// folder it is joined to, on any system.
#[must_use]
pub fn file_name_holds(name: &str) -> bool {
    name.len() <= MAX_NAME
        && name.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.contains(|c: char| c.is_control() || matches!(c, '\\' | ':'))
        })
}

impl Statement {
    /// A statement that `files` are signed for `purpose`. They may come in any order. `details` is
    /// whatever else the signature must cover, and may be empty.
    ///
    /// # Errors
    /// The first rule of the format that does not hold.
    pub fn new(
        purpose: &str,
        mut files: Vec<SignedFile>,
        details: Map<String, Value>,
    ) -> Result<Statement, StatementError> {
        files.sort_by(|a, b| a.name.cmp(&b.name));
        Statement::checked(purpose, files, details)
    }

    fn checked(
        purpose: &str,
        files: Vec<SignedFile>,
        details: Map<String, Value>,
    ) -> Result<Statement, StatementError> {
        if !purpose_holds(purpose) {
            return Err(StatementError::Purpose(purpose.to_string()));
        }
        if !(1..=MAX_FILES).contains(&files.len()) {
            return Err(StatementError::FileCount(files.len()));
        }
        let mut before: Option<&str> = None;
        for file in &files {
            if !file_name_holds(&file.name) {
                return Err(StatementError::FileName(file.name.clone()));
            }
            if !is_lower_hex(&file.sha256, 64) {
                return Err(StatementError::FileHash(file.name.clone()));
            }
            if before.is_some_and(|name| name >= file.name.as_str()) {
                return Err(StatementError::FileOrder(file.name.clone()));
            }
            before = Some(&file.name);
        }
        let details = Value::Object(details);
        if canonical_json(&details).is_none_or(|text| text.len() > MAX_DETAILS) {
            return Err(StatementError::Details);
        }
        let text = canonical_json(&value_of(purpose, &files, &details)).ok_or(StatementError::Details)?;
        let Value::Object(details) = details else {
            return Err(StatementError::Details);
        };
        Ok(Statement {
            purpose: purpose.to_string(),
            files,
            details,
            digest: hex::encode(Sha256::digest(format!("{DOMAIN}{text}"))),
        })
    }

    /// The statement that `value` spells, when it is one in every detail.
    ///
    /// # Errors
    /// The first rule of the format that does not hold.
    pub fn from_value(value: &Value) -> Result<Statement, StatementError> {
        let object = value
            .as_object()
            .filter(|object| object.len() == 5)
            .ok_or(StatementError::Shape)?;
        let field = |key: &str| object.get(key).ok_or(StatementError::Shape);
        if field("v")?.as_u64() != Some(1) || field("kind")?.as_str() != Some(KIND) {
            return Err(StatementError::Shape);
        }
        let files = field("files")?.as_array().ok_or(StatementError::Shape)?;
        Statement::checked(
            field("purpose")?.as_str().ok_or(StatementError::Shape)?,
            files
                .iter()
                .map(|file| file_of(file).ok_or(StatementError::Shape))
                .collect::<Result<_, _>>()?,
            field("details")?
                .as_object()
                .ok_or(StatementError::Shape)?
                .clone(),
        )
    }

    /// The statement as JSON.
    #[must_use]
    pub fn to_value(&self) -> Value {
        value_of(&self.purpose, &self.files, &Value::Object(self.details.clone()))
    }

    /// What the wallet signs: the ROLA challenge, 32 bytes in hex. It is the SHA-256 of
    /// `radixdlt-sign/v1|` and the statement as canonical JSON.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// What the signature is for.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// The files, in order of name.
    #[must_use]
    pub fn files(&self) -> &[SignedFile] {
        &self.files
    }

    /// What else the signature covers.
    #[must_use]
    pub fn details(&self) -> &Map<String, Value> {
        &self.details
    }

    /// Checks that `content` is the file that was signed as `name`.
    ///
    /// This says nothing about who signed: [`crate::SignedStatement::verify`] does.
    ///
    /// # Errors
    /// [`FileError`] when it is not, or when it cannot be read.
    pub fn check(&self, name: &str, content: impl Read) -> Result<(), FileError> {
        let file = self
            .files
            .iter()
            .find(|file| file.name == name)
            .ok_or_else(|| FileError::NotListed(name.to_string()))?;
        if sha256_hex(content).map_err(FileError::Read)? == file.sha256 {
            Ok(())
        } else {
            Err(FileError::Different(name.to_string()))
        }
    }
}

fn value_of(purpose: &str, files: &[SignedFile], details: &Value) -> Value {
    let files: Vec<Value> = files
        .iter()
        .map(|file| json!({ "name": file.name, "sha256": file.sha256 }))
        .collect();
    json!({ "v": 1, "kind": KIND, "purpose": purpose, "files": files, "details": details })
}

fn file_of(value: &Value) -> Option<SignedFile> {
    let object = value.as_object().filter(|object| object.len() == 2)?;
    Some(SignedFile {
        name: object.get("name")?.as_str()?.to_string(),
        sha256: object.get("sha256")?.as_str()?.to_string(),
    })
}

#[cfg(test)]
mod tests;
