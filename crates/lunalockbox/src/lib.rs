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
pub use crypto::FORMAT_VERSION;
pub use query::{Query, validate_tag};
pub use snapshot::Checkpoint;
#[cfg(all(unix, feature = "local"))]
pub use vault::PrunePlan;
pub use vault::{Edit, Import, Vault};

pub type Result<T> = std::result::Result<T, Error>;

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
