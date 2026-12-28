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
use crate::signed::MAX_SIGNATURES;

const KIND: &str = "radixdlt-sign";
/// What the digested bytes start with, so they can never be read as anything else.
const DOMAIN: &str = "radixdlt-sign/v1|";

/// The most files a statement lists.
pub const MAX_FILES: usize = 256;
/// The longest file name, in bytes.
pub const MAX_NAME: usize = 200;
/// The most bytes [`Statement::details`] takes as canonical JSON.
pub const MAX_DETAILS: usize = 16 * 1024;
/// The most objects and lists one inside another in [`Statement::details`], counting itself.
pub const MAX_DEPTH: usize = 64;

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
    /// There are more than [`crate::MAX_SIGNATURES`] signatures.
    SignatureCount(usize),
    /// The details are longer than [`MAX_DETAILS`], deeper than [`MAX_DEPTH`], or hold a number that
    /// is not an integer from -(2^53 - 1) to 2^53 - 1, those that every language reads exactly.
    Details,
}

/// `text` as it is safe to print. It comes from a file nobody has checked yet, so what would give
/// orders to the terminal is escaped and what is too long is cut.
pub(crate) fn shown(text: &str) -> String {
    text.chars().take(MAX_NAME).flat_map(char::escape_debug).collect()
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
                format!("the purpose «{}» is not a word of lower-case letters, digits and hyphens", shown(p)),
                format!("el propósito «{}» no es una palabra de minúsculas, cifras y guiones", shown(p))
            ),
            StatementError::FileCount(n) => tr!(
                lang,
                format!("{n} files: a statement lists from 1 to {MAX_FILES}"),
                format!("{n} ficheros: una declaración lleva de 1 a {MAX_FILES}")
            ),
            StatementError::FileName(n) => tr!(
                lang,
                format!("the file name «{}» is not allowed", shown(n)),
                format!("el nombre de fichero «{}» no está permitido", shown(n))
            ),
            StatementError::FileHash(n) => tr!(
                lang,
                format!("the hash of «{}» is not a SHA-256 in lower-case hex", shown(n)),
                format!("la huella de «{}» no es un SHA-256 en hexadecimal y minúsculas", shown(n))
            ),
            StatementError::FileOrder(n) => tr!(
                lang,
                format!("«{}» is listed twice or out of order", shown(n)),
                format!("«{}» aparece dos veces o fuera de orden", shown(n))
            ),
            StatementError::SignatureCount(n) => tr!(
                lang,
                format!("{n} signatures: {MAX_SIGNATURES} at most"),
                format!("{n} firmas: como mucho, {MAX_SIGNATURES}")
            ),
            StatementError::Details => tr!(
                lang,
                format!("the details take more than {MAX_DETAILS} bytes, have more than {MAX_DEPTH} objects or lists one inside another, or hold a number that is not a whole one or is too large"),
                format!("los detalles ocupan más de {MAX_DETAILS} bytes, tienen más de {MAX_DEPTH} objetos o listas unos dentro de otros, o llevan un número que no es entero o es demasiado grande")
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
    /// The file, which is given, could not be read.
    Read(String, io::Error),
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        let msg = match self {
            FileError::NotListed(n) => tr!(
                lang,
                format!("«{}» is not among the signed files", shown(n)),
                format!("«{}» no está entre los ficheros firmados", shown(n))
            ),
            FileError::Different(n) => tr!(
                lang,
                format!("the content of «{}» is not what was signed", shown(n)),
                format!("el contenido de «{}» no es el que se firmó", shown(n))
            ),
            FileError::Read(n, e) => tr!(
                lang,
                format!("«{}» cannot be read: {e}", shown(n)),
                format!("no se puede leer «{}»: {e}", shown(n))
            ),
        };
        f.write_str(&msg)
    }
}

impl std::error::Error for FileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FileError::Read(_, e) => Some(e),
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

/// Whether `name` can be a file of a statement: names joined by `/`, at most [`MAX_NAME`] bytes in
/// all, that every system can write as they are. So it never leaves the folder it is joined to, it
/// is never a device of Windows, and it has none of the characters that are not seen or that change
/// the order of the text. Two names can still look the same, with letters of different alphabets, or
/// be the same file where upper and lower case are not told apart.
#[must_use]
pub fn file_name_holds(name: &str) -> bool {
    name.len() <= MAX_NAME
        && name.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                // Windows drops these, and the name would be the one of another file.
                && !part.ends_with(['.', ' '])
                && !part.contains(|c: char| c.is_control() || is_unseen(c) || r#"\:*?"<>|"#.contains(c))
                && !is_device(part)
        })
}

/// Characters that are not seen, or that change the order in which the others are seen: those that
/// Unicode calls `Default_Ignorable_Code_Point`, the line separators and the annotation marks.
fn is_unseen(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Whether `value` has at most `levels` objects and lists one inside another.
fn fits_in(value: &Value, levels: usize) -> bool {
    let inside = levels.checked_sub(1);
    match value {
        Value::Object(map) => inside.is_some_and(|left| map.values().all(|value| fits_in(value, left))),
        Value::Array(items) => inside.is_some_and(|left| items.iter().all(|value| fits_in(value, left))),
        _ => true,
    }
}

/// Whether Windows opens a device, and not a file, for this name: `NUL`, and `nul.txt` too.
fn is_device(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or(part)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let port = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || port.is_some_and(|number| {
        let mut chars = number.chars();
        matches!(
            (chars.next(), chars.next()),
            (Some('0'..='9' | '¹' | '²' | '³'), None)
        )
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
        // First the depth: what follows goes down all of it.
        if !fits_in(&details, MAX_DEPTH)
            || canonical_json(&details).is_none_or(|text| text.len() > MAX_DETAILS)
        {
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
    /// This says nothing about who signed: [`crate::SignedStatement::verify`] does. Use the same
    /// copy that was checked, in a folder where only this program writes: a file that is opened again
    /// by its path may have changed in between.
    ///
    /// # Errors
    /// [`FileError`] when it is not, or when it cannot be read.
    pub fn check(&self, name: &str, content: impl Read) -> Result<(), FileError> {
        let file = self
            .files
            .iter()
            .find(|file| file.name == name)
            .ok_or_else(|| FileError::NotListed(name.to_string()))?;
        if sha256_hex(content).map_err(|e| FileError::Read(name.to_string(), e))? == file.sha256 {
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
