//! Standalone encrypted file storage. See SECURITY.md for protections and limitations.
#![forbid(unsafe_code)]

mod catalog;
mod cipher;
mod crypto;
mod pages;
mod parallel;
mod query;
mod snapshot;
pub mod store;
mod vault;

#[cfg(all(unix, feature = "local"))]
mod export;
#[cfg(all(unix, feature = "local"))]
mod extract_tree;
#[cfg(all(unix, feature = "local"))]
mod import_tree;

pub use catalog::{Entry, MAX_PATH_BYTES, validate_path};
pub use cipher::CipherId;
pub use query::{Query, parse_tag_list, validate_tag};
pub use snapshot::Checkpoint;
#[cfg(all(unix, feature = "local"))]
pub use vault::PrunePlan;
pub use vault::{Edit, Import, Vault};

pub type Result<T> = std::result::Result<T, Error>;

/// Default on-disk version for new vaults. Use [Vault::format_version] for an open vault.
pub const FORMAT_VERSION: u8 = FormatVersion::V2 as u8;

/// Authenticated on-disk format. A vault keeps its original version across all writes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum FormatVersion {
    /// Original dictionary grammar for interoperability with v1-only readers.
    V1 = 1,
    /// Literal UTF-8 tags, including whitespace and query punctuation.
    #[default]
    V2 = 2,
}

impl TryFrom<u8> for FormatVersion {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            _ => Err(Error::Unsupported),
        }
    }
}

impl FormatVersion {
    /// Check one exact label against this version's dictionary rules.
    pub fn validate_tag(self, tag: &str) -> Result<()> {
        match self {
            Self::V1 => query::validate_v1_tag(tag),
            Self::V2 => validate_tag(tag),
        }
    }
}

/// Diagnostics deliberately exclude paths, query text, credentials and server replies.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid input")]
    InvalidInput,
    #[error("a resource limit was exceeded")]
    TooLarge,
    #[error("incorrect vault password or damaged encrypted data")]
    Authentication,
    #[error("vault data is incomplete or invalid")]
    Corrupt,
    #[error("the vault does not match the trusted checkpoint")]
    History,
    #[error("storage or input/output unavailable")]
    Unavailable,
    #[error("unsupported format or storage capability")]
    Unsupported,
    #[error("backend cannot safely publish changes")]
    ReadOnly,
    #[error("destination exists or revision changed")]
    Conflict,
    #[error("commit outcome unknown. Reopen and inspect before retrying")]
    CommitUncertain,
    #[error("cleanup incomplete. Verify the current files and preview cleanup again")]
    CleanupIncomplete,
    #[error("session closed after a storage failure. Reopen before continuing")]
    Closed,
    #[error("secure randomness unavailable")]
    Random,
    #[error("could not secure key memory")]
    Protection,
    #[error("entry not found")]
    NotFound,
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Unavailable
    }
}
