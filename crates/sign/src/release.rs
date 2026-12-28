//! Signed software releases: a [`Statement`] whose purpose is [`PURPOSE`] and whose details say
//! which product, which version and which commit the files were built from.
//!
//! The accounts that may sign a release are compiled into the program that updates itself: nothing
//! a server or a download says can add one. To change them, publish a release, signed by the
//! accounts of the one before, that carries the new ones.
//!
//! A signature protects whoever already has the program. It cannot protect a first installation
//! made with an installer that comes from the same place as the files: whoever can change the files
//! there can change the installer too. Nor does it tell that there is a newer version: a server can
//! keep that to itself, and the program goes on with the one it has.

use radixdlt_i18n::{tr, Lang};
use serde_json::{Map, Value};

use crate::hash::is_lower_hex;
use crate::signed::{Refusal, SignedStatement, Trust, Verified};
use crate::statement::{purpose_holds, shown, SignedFile, Statement};

/// The purpose of the statement of a release.
pub const PURPOSE: &str = "release";

/// `MAJOR.MINOR.PATCH`, ordered as numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Changes when something stops being compatible.
    pub major: u32,
    /// Changes when something is added.
    pub minor: u32,
    /// Changes when something is fixed.
    pub patch: u32,
}

impl Version {
    /// The version that `text` spells in its only spelling: `0.12.3`, and not `v0.12.3`, `0.12` or
    /// `00.12.3`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Version> {
        let mut parts = text.split('.').map(|part| {
            let one_spelling =
                part.bytes().all(|b| b.is_ascii_digit()) && (part == "0" || !part.starts_with('0'));
            one_spelling.then(|| part.parse::<u32>().ok()).flatten()
        });
        let version = Version {
            major: parts.next()??,
            minor: parts.next()??,
            patch: parts.next()??,
        };
        parts.next().is_none().then_some(version)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Why a statement is not the release it should be. `Display` is localized to the system language.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReleaseError {
    /// The details are not a product, a version and a commit, and nothing else.
    Details,
    /// It is a release of another product, which is given.
    Product(String),
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        let msg = match self {
            ReleaseError::Details => tr!(
                lang,
                "the release does not say its product, version and commit as it should".to_string(),
                "la versión no dice como debe su producto, su número y su commit".to_string()
            ),
            ReleaseError::Product(p) => tr!(
                lang,
                format!("this is a release of another product: «{}»", shown(p)),
                format!("esto es una versión de otro producto: «{}»", shown(p))
            ),
        };
        f.write_str(&msg)
    }
}

impl std::error::Error for ReleaseError {}

/// What a release is, besides its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The product, a word like a purpose (`radixd`).
    pub product: String,
    /// Its version.
    pub version: Version,
    /// The git commit it was built from, in lower-case hex (40 characters, or 64 with SHA-256).
    pub commit: String,
}

impl Release {
    /// The statement to sign for this release and its `files`.
    ///
    /// # Errors
    /// [`Refusal::Release`] when the product or the commit is not written as it must be, and
    /// [`Refusal::Statement`] when the files are not.
    pub fn statement(&self, files: Vec<SignedFile>) -> Result<Statement, Refusal> {
        if !self.holds() {
            return Err(Refusal::Release(ReleaseError::Details));
        }
        let mut details = Map::new();
        details.insert("product".into(), Value::from(self.product.clone()));
        details.insert("version".into(), Value::from(self.version.to_string()));
        details.insert("commit".into(), Value::from(self.commit.clone()));
        Ok(Statement::new(PURPOSE, files, details)?)
    }

    /// The release that `statement` describes. It does not look at who signed it.
    ///
    /// # Errors
    /// [`Refusal::Purpose`] when it was not signed as a release, and [`Refusal::Release`] when it
    /// does not say which one.
    pub fn of(statement: &Statement) -> Result<Release, Refusal> {
        if statement.purpose() != PURPOSE {
            return Err(Refusal::Purpose(statement.purpose().to_string()));
        }
        let details = statement.details();
        let text = |key: &str| details.get(key).and_then(Value::as_str);
        let read = || {
            Some(Release {
                product: text("product")?.to_string(),
                version: Version::parse(text("version")?)?,
                commit: text("commit")?.to_string(),
            })
        };
        read()
            .filter(|release| details.len() == 3 && release.holds())
            .ok_or(Refusal::Release(ReleaseError::Details))
    }

    fn holds(&self) -> bool {
        purpose_holds(&self.product) && [40, 64].iter().any(|length| is_lower_hex(&self.commit, *length))
    }
}

/// Checks that `signed` is a release of `product`, signed by enough of the accounts of one of
/// `trusts`. What is left to do: [`may_install`], and [`Statement::check`] with each file.
///
/// # Errors
/// The [`Refusal`] that applies.
pub fn verify(
    signed: &SignedStatement,
    product: &str,
    trusts: &[Trust],
) -> Result<(Release, Verified), Refusal> {
    let release = Release::of(signed.statement())?;
    if release.product != product {
        return Err(Refusal::Release(ReleaseError::Product(release.product)));
    }
    let verified = signed.verify(PURPOSE, trusts)?;
    Ok((release, verified))
}

/// What installing a release would be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    /// To a newer version.
    Newer,
    /// The installed version, again.
    Same,
    /// Back to the version that was installed before, because it was asked for.
    Rollback,
}

/// Why a release, however well signed, is not installed. `Display` is localized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstallRefusal {
    /// It is older than the installed version, and going back was not asked for. An old release
    /// may have a flaw that the newer one fixed.
    Older,
    /// Going back was asked for, but this is not the version that was installed before.
    NotThePrevious,
}

impl std::fmt::Display for InstallRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lang = Lang::detect();
        f.write_str(match self {
            InstallRefusal::Older => tr!(
                lang,
                "this version is older than the installed one",
                "esta versión es más antigua que la instalada"
            ),
            InstallRefusal::NotThePrevious => tr!(
                lang,
                "it is only possible to go back to the version that was installed before",
                "solo se puede volver a la versión que estaba instalada antes"
            ),
        })
    }
}

impl std::error::Error for InstallRefusal {}

/// What the program that updates itself has now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed {
    /// The installed version. If it cannot be read, stop: without it, any old release would pass.
    pub version: Version,
    /// The version that was installed before it, if there was one.
    pub previous: Option<Version>,
}

/// Whether `offered` may take the place of `installed`. `rollback` says that going back to the
/// previous version was asked for.
///
/// # Errors
/// An [`InstallRefusal`] for an older version, unless it is the previous one and was asked for.
pub fn may_install(
    offered: Version,
    installed: Installed,
    rollback: bool,
) -> Result<Install, InstallRefusal> {
    use std::cmp::Ordering::{Equal, Greater, Less};
    match offered.cmp(&installed.version) {
        Greater => Ok(Install::Newer),
        Equal => Ok(Install::Same),
        Less if !rollback => Err(InstallRefusal::Older),
        Less if installed.previous == Some(offered) => Ok(Install::Rollback),
        Less => Err(InstallRefusal::NotThePrevious),
    }
}

#[cfg(test)]
mod tests;
