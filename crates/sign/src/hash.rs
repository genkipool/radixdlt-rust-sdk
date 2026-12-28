//! Hashing a file as it is read, so its size does not matter.

use std::io::{self, Read};

use blake2::digest::consts::U32;
use blake2::Blake2b;
use sha2::{Digest, Sha256};

/// The SHA-256 of everything `reader` gives, in lower-case hex.
///
/// # Errors
/// Whatever reading fails with.
pub fn sha256_hex(reader: impl Read) -> io::Result<String> {
    hash_hex::<Sha256>(reader)
}

/// The Blake2b-256 of everything `reader` gives, in lower-case hex.
pub(crate) fn blake2b256_hex(reader: impl Read) -> io::Result<String> {
    hash_hex::<Blake2b<U32>>(reader)
}

fn hash_hex<D: Digest + io::Write>(mut reader: impl Read) -> io::Result<String> {
    let mut hasher = D::new();
    io::copy(&mut reader, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Whether `text` is `length` characters of lower-case hex.
pub(crate) fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
