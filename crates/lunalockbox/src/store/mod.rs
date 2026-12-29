//! Backend contract for opaque, already encrypted objects.
use crate::{Error, Result};
mod maintenance;
pub use maintenance::MaintenanceStore;

#[cfg(all(unix, feature = "local"))]
pub(crate) mod local;
#[cfg(all(unix, feature = "local"))]
pub use local::Local;

/// File name used by the shared directory layout for the mutable head.
pub const HEAD: &str = "head.llb";
/// Maximum serialized head length in bytes. Enforce the smaller of this and the requested limit.
pub const HEAD_LIMIT: usize = crate::crypto::max_head_len(crate::CipherId::Cascade);

/// Validate a flat storage name before resolving it within a backend.
/// Immutable object creation must additionally reject [`HEAD`].
pub fn check_name(name: &str) -> Result<()> {
    if name == HEAD
        || (name.len() == 64
            && name
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    {
        Ok(())
    } else {
        Err(Error::InvalidInput)
    }
}

/// Opaque backend concurrency token. An empty token marks a read-only
/// snapshot. Never use it to authenticate vault data.
#[derive(Clone, PartialEq, Eq)]
pub struct Revision(pub Vec<u8>);

impl Revision {
    /// Use when storage cannot guarantee conditional publication.
    pub fn read_only() -> Self {
        Self(Vec::new())
    }

    /// True when the provider supplied a token for a conditional update.
    pub fn is_writable(&self) -> bool {
        !self.0.is_empty()
    }
}

/// Storage supplied by the host for one vault. The host owns connections,
/// credentials, timeouts and any protocol-specific concurrency mechanisms.
/// The library sends opaque names and encrypted records with public framing.
///
/// Read-only implementations supply [`Store::read`] and [`Store::head`] and
/// return [`Revision::read_only`]. Writers must implement both mutations,
/// preserve immutable objects and serialize conditional head publication
/// across all cooperating writers. A separate check followed by an
/// unconditional write cannot provide this guarantee.
pub trait Store {
    /// Preflight the destination before publishing an initial head. Publication must still be exclusive.
    fn prepare_create(&self) -> Result<()> {
        Ok(())
    }
    /// Reject a session that cannot publish updates before consuming input.
    /// This supplements the revision check and never authorizes publication.
    fn prepare_update(&self) -> Result<()> {
        Ok(())
    }
    /// Read at most limit bytes, rejecting any longer object without truncating.
    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>>;
    /// Opt in to concurrent reads of immutable pages and file chunks from the same vault.
    /// Return `Some(self)` only if independent reads can safely overlap and
    /// complete out of order. The default keeps calls on the caller's thread.
    fn parallel_reader(&self) -> Option<&(dyn Store + Sync)> {
        None
    }
    /// Fetch the head and its revision together.
    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)>;
    /// Create an immutable object exclusively. Never overwrite an existing object.
    fn create(&self, _name: &str, _bytes: &[u8]) -> Result<()> {
        Err(Error::ReadOnly)
    }
    /// Create a missing head or replace the matching revision. Creation and
    /// metadata edits can publish without any preceding chunk writes. Each successful
    /// change must return a fresh, nonempty token for the new head. If the outcome
    /// cannot be established after sending the change, return CommitUncertain.
    fn publish(&self, _expected: Option<&Revision>, _bytes: &[u8]) -> Result<Revision> {
        Err(Error::ReadOnly)
    }
}
