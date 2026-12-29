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
mod tag_ids;
mod vault;

#[cfg(all(unix, feature = "local"))]
mod export;
#[cfg(all(unix, feature = "local"))]
pub use export::export as export_new;
#[cfg(all(unix, feature = "local"))]
mod extract_tree;
#[cfg(all(unix, feature = "local"))]
mod import_tree;
#[cfg(all(unix, feature = "local"))]
pub use import_tree::TreeOptions;

pub use catalog::{Entry, MAX_PATH, MAX_PATH_BYTES, validate_path};
pub use cipher::CipherId;
pub use query::{Comparison, Filter, MAX_TAG_BYTES, Query, parse_tag_list, validate_tag};
pub use snapshot::Checkpoint;
#[cfg(all(unix, feature = "local"))]
pub use vault::PrunePlan;
pub use vault::{Edit, Import, ImportReport, RemotePrunePlan, Selection, TagMode, Vault};

pub type Result<T> = std::result::Result<T, Error>;

/// Authenticated format identifier in the public header.
pub const FORMAT_VERSION: u8 = 1;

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
