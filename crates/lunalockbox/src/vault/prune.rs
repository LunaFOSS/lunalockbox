//! Manual cleanup of unreachable local metadata pages and file chunks.

use super::{CHUNK, Chunk, Vault};
use crate::{
    Checkpoint, Error, Result,
    store::{Local, local::Candidate},
};

/// A checked preview tied to the exclusive maintenance session.
/// Dropping the plan leaves every object in place.
pub struct PrunePlan<'a> {
    vault: &'a mut Vault<Local>,
    inventory: Vec<Candidate>,
    remove: Vec<bool>,
    bytes: u64,
}

impl Vault<Local> {
    /// Verify every current page and file and preview unused objects for removal.
    /// Requires [Local::open_for_maintenance] on a dedicated vault directory
    /// with all other clients and sync tools stopped. Unreferenced objects
    /// can include unpublished uploads and divergent branches.
    pub fn prune_plan(&mut self) -> Result<PrunePlan<'_>> {
        let state = self.state()?;
        let inventory = self.store.inventory()?;
        self.store.check_revision(&state.revision)?;
        // Metadata pages and file chunks share the same maximum record size.
        let overhead = state.keys.content.id().overhead() as u64;
        let mut remove: Vec<bool> = inventory
            .iter()
            .map(|item| item.bytes > overhead && item.bytes <= CHUNK as u64 + overhead)
            .collect();
        let mut protect = |id| -> Result<()> {
            let slot = inventory
                .binary_search_by_key(&id, |item| item.id)
                .map_err(|_| Error::Corrupt)?;
            // Each live object needs a distinct, plausible inventory entry.
            if !std::mem::take(&mut remove[slot]) {
                return Err(Error::Corrupt);
            }
            Ok(())
        };
        for id in state.pages.ids() {
            protect(id)?;
        }
        for file in &state.files {
            let chunks = file.size.div_ceil(CHUNK as u64);
            if chunks > inventory.len() as u64 {
                return Err(Error::Corrupt);
            }
            for index in 0..chunks {
                protect(Chunk::object_id(file, index))?;
            }
        }
        self.verify()?;
        let bytes = inventory
            .iter()
            .zip(&remove)
            .filter(|(_, delete)| **delete)
            .map(|(item, _)| item.bytes)
            .sum();
        Ok(PrunePlan {
            vault: self,
            inventory,
            remove,
            bytes,
        })
    }
}

impl PrunePlan<'_> {
    /// Count of unused objects selected for removal.
    pub fn objects(&self) -> usize {
        self.remove.iter().filter(|&&delete| delete).count()
    }

    /// Total logical bytes of the selected ciphertext.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Permanently unlink the previewed objects. The independently saved
    /// checkpoint must match the current head exactly. After interruption,
    /// verify the vault and prepare a fresh plan.
    pub fn apply(mut self, trusted: Checkpoint) -> Result<()> {
        let state = self.vault.state()?;
        if state.checkpoint != trusted {
            return Err(Error::History);
        }
        // Recheck both live and unused objects after user confirmation.
        self.vault.store.recheck(&self.inventory)?;
        let mut remove = self.remove.into_iter();
        self.inventory.retain(|_| remove.next() == Some(true));
        let outcome = self.vault.store.sweep(&state.revision, &self.inventory);
        if matches!(outcome, Err(Error::CleanupIncomplete)) {
            self.vault.state = None;
        }
        outcome
    }
}
