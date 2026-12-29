//! A preview only ever protects references from the authenticated catalog.
//! Storage listings supply candidates for deletion, never live references.

use super::{CHUNK, Chunk, Update, Vault};
use crate::{
    Checkpoint, Error, Result,
    snapshot::State,
    store::{HEAD_LIMIT, MaintenanceStore},
};

fn live_count(state: &State) -> Result<usize> {
    state
        .files
        .iter()
        .try_fold(state.pages.ids().count(), |n, file| {
            let chunks =
                usize::try_from(file.size.div_ceil(CHUNK as u64)).map_err(|_| Error::TooLarge)?;
            n.checked_add(chunks).ok_or(Error::TooLarge)
        })
}

fn live_ids(state: &State) -> impl Iterator<Item = [u8; 32]> + '_ {
    state.pages.ids().chain(
        state.files.iter().flat_map(|file| {
            (0..file.size.div_ceil(CHUNK as u64)).map(|i| Chunk::object_id(file, i))
        }),
    )
}

fn plausible(state: &State, bytes: u64) -> bool {
    let overhead = state.keys.content.id().overhead() as u64;
    bytes > overhead && bytes <= CHUNK as u64 + overhead
}

struct Unused<I> {
    id: [u8; 32],
    bytes: u64,
    identity: I,
}

/// A fixed list of unused objects on a store with conditional publication.
/// Dropping the plan leaves the head and all objects untouched.
pub struct RemotePrunePlan<'a, S: MaintenanceStore> {
    vault: &'a mut Vault<S>,
    live: Vec<[u8; 32]>,
    unused: Vec<Unused<S::Identity>>,
    deferred: usize,
    bytes: u64,
}

// Only retain validators for unused objects. Allow over 30 million live
// objects while bounding inventory memory independently of the catalog.
const MAX_INVENTORY_BYTES: usize = 1024 * 1024 * 1024;
const MAX_VISITS: usize = 64 * 1024 * 1024;

impl<S: MaintenanceStore> Vault<S> {
    fn check_prune_head(&self) -> Result<()> {
        let state = self.state()?;
        let (head, revision) = self.store.head(HEAD_LIMIT)?;
        if revision != state.revision || !state.checkpoint.matches_head(&head) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn visit_unused(
        &self,
        live: &[[u8; 32]],
        mut visit: impl FnMut(Unused<S::Identity>) -> Result<()>,
    ) -> Result<()> {
        let state = self.state()?;
        let mut seen = vec![false; live.len()];
        let mut remaining = MAX_VISITS;
        self.store.visit_objects(&mut |id, bytes, identity| {
            remaining = remaining.checked_sub(1).ok_or(Error::TooLarge)?;
            if let Ok(slot) = live.binary_search(&id) {
                if !plausible(state, bytes) || std::mem::replace(&mut seen[slot], true) {
                    return Err(Error::Corrupt);
                }
            } else if plausible(state, bytes) {
                visit(Unused {
                    id,
                    bytes,
                    identity,
                })?;
            }
            Ok(())
        })?;
        if seen.contains(&false) {
            return Err(Error::Corrupt);
        }
        self.check_prune_head()
    }

    /// Preview manual cleanup without publishing or deleting anything.
    /// Use a dedicated namespace, stop other clients and back up first.
    /// Full verification of live data runs on apply, before publication.
    /// Large inventories may require multiple plans. See [RemotePrunePlan::deferred].
    /// A stale reader can still need objects from an older snapshot.
    pub fn remote_prune_plan(&mut self) -> Result<RemotePrunePlan<'_, S>> {
        self.check_prune_head()?;
        let state = self.state()?;
        let n = live_count(state)?;
        // Include one presence flag per ID during inventory checks.
        let mut budget = MAX_INVENTORY_BYTES
            .checked_sub(n.saturating_mul(33))
            .ok_or(Error::TooLarge)?;
        let mut live = Vec::new();
        live.try_reserve_exact(n).map_err(|_| Error::TooLarge)?;
        live.extend(live_ids(state));
        live.sort_unstable();
        if live.windows(2).any(|p| p[0] == p[1]) {
            return Err(Error::Corrupt);
        }

        let mut unused = Vec::new();
        let mut bytes = 0;
        let mut deferred = 0;
        self.visit_unused(&live, |item| {
            let extra = self.store.identity_heap_bytes(&item.identity);
            let cost = size_of::<Unused<S::Identity>>() + 1;
            let grow = unused.len() == unused.capacity();
            if deferred > 0 || extra > budget || (grow && cost > budget - extra) {
                if unused.is_empty() {
                    return Err(Error::TooLarge);
                }
                deferred += 1;
                return Ok(());
            }
            budget -= extra;
            if grow {
                let more = unused.len().max(64).min(budget / cost);
                unused
                    .try_reserve_exact(more)
                    .map_err(|_| Error::TooLarge)?;
                budget -= more * cost;
            }
            bytes += item.bytes;
            unused.push(item);
            Ok(())
        })?;
        unused.sort_unstable_by_key(|obj| obj.id);
        if unused.windows(2).any(|p| p[0].id == p[1].id) {
            return Err(Error::Conflict);
        }
        Ok(RemotePrunePlan {
            vault: self,
            live,
            unused,
            deferred,
            bytes,
        })
    }
}

impl<S: MaintenanceStore> RemotePrunePlan<'_, S> {
    /// Number of objects selected for deletion.
    pub fn objects(&self) -> usize {
        self.unused.len()
    }

    /// Total logical bytes of selected ciphertext.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Number of additional candidates outside this plan's memory budget.
    /// After applying, save the new checkpoint and preview again if nonzero.
    pub fn deferred(&self) -> usize {
        self.deferred
    }

    /// Require the exact independently trusted checkpoint. For a nonempty
    /// selection, publish the same catalog under a new generation before
    /// deleting objects. This invalidates previous writers' revisions.
    /// Later writers can reference only current objects and newly created ones.
    /// After a partial cleanup reopen, verify and prepare a new preview.
    pub fn apply(self, trusted: Checkpoint) -> Result<()> {
        if self.vault.checkpoint()? != trusted {
            return Err(Error::History);
        }
        self.vault.check_prune_head()?;
        if self.unused.is_empty() {
            return Ok(());
        }
        self.vault.writable_files()?;
        self.vault.store.prepare_cleanup()?;
        let mut seen = vec![false; self.unused.len()];
        let mut deferred = self.deferred;
        self.vault.visit_unused(&self.live, |item| {
            let Ok(i) = self.unused.binary_search_by_key(&item.id, |obj| obj.id) else {
                deferred = deferred.checked_sub(1).ok_or(Error::Conflict)?;
                return Ok(());
            };
            let old = &self.unused[i];
            if seen[i] || old.bytes != item.bytes || old.identity != item.identity {
                return Err(Error::Conflict);
            }
            seen[i] = true;
            Ok(())
        })?;
        if deferred != 0 || seen.contains(&false) {
            return Err(Error::Conflict);
        }
        // Validate the bytes after the confirmation pause, including live
        // objects that were damaged without an accompanying head change.
        self.vault.verify()?;
        // No listing after publication can enlarge the deletion set.
        self.vault.update(|_, _| Ok(Update::IndexReady))?;
        if self.vault.check_prune_head().is_err() {
            self.vault.state = None;
            return Err(Error::CommitUncertain);
        }
        for item in self.unused {
            if self
                .vault
                .store
                .delete_object(&item.id, &item.identity)
                .is_err()
            {
                self.vault.state = None;
                return Err(Error::CleanupIncomplete);
            }
        }
        Ok(())
    }
}

#[cfg(all(unix, feature = "local"))]
pub use local::PrunePlan;

#[cfg(all(unix, feature = "local"))]
mod local {
    use super::*;
    use crate::store::{Local, local::Candidate};

    // Scan oversized inventories in bounded partitions by the first byte of
    // the opaque object ID. Most vaults need a single pass.
    const MAX_PARTITIONS: u8 = 16;

    /// A checked preview tied to the exclusive maintenance session.
    /// Dropping the plan leaves every object in place.
    pub struct PrunePlan<'a> {
        vault: &'a mut Vault<Local>,
        stamps: Vec<[u8; 32]>,
        objects: usize,
        bytes: u64,
        limit: usize,
    }

    impl Vault<Local> {
        fn partition(
            &self,
            index: u8,
            parts: u8,
            limit: usize,
            expected: Option<[u8; 32]>,
        ) -> Result<([u8; 32], Vec<Candidate>)> {
            let state = self.state()?;
            let selected = |id: &[u8; 32]| id[0] % parts == index;
            let mut items = self.store.scan(limit, selected)?;
            let stamp = Candidate::stamp(&items);
            if expected.is_some_and(|old| old != stamp) {
                return Err(Error::Conflict);
            }
            let mut remove: Vec<_> = items
                .iter()
                .map(|item| plausible(state, item.bytes))
                .collect();
            for id in live_ids(state).filter(selected) {
                let slot = items
                    .binary_search_by_key(&id, |item| item.id)
                    .map_err(|_| Error::Corrupt)?;
                if !std::mem::take(&mut remove[slot]) {
                    return Err(Error::Corrupt);
                }
            }
            let mut remove = remove.into_iter();
            items.retain(|_| remove.next() == Some(true));
            Ok((stamp, items))
        }

        /// Verify every current page and file and preview unused objects for removal.
        /// Requires [Local::open_for_maintenance] on a dedicated vault directory
        /// with all other clients and sync tools stopped.
        pub fn prune_plan(&mut self) -> Result<PrunePlan<'_>> {
            self.prune_with_limit(Candidate::LIMIT)
        }

        fn prune_with_limit(&mut self, limit: usize) -> Result<PrunePlan<'_>> {
            let state = self.state()?;
            let live = live_count(state)?;
            let mut parts = 1;
            loop {
                if live <= limit * usize::from(parts) {
                    let mut stamps = Vec::new();
                    let mut objects = 0;
                    let mut bytes = 0;
                    for index in 0..parts {
                        let (stamp, unused) = match self.partition(index, parts, limit, None) {
                            Err(Error::TooLarge) => break,
                            result => result?,
                        };
                        stamps.push(stamp);
                        objects += unused.len();
                        bytes += unused.iter().map(|item| item.bytes).sum::<u64>();
                    }
                    if stamps.len() == usize::from(parts) {
                        self.store.check_revision(&state.revision)?;
                        self.verify()?;
                        return Ok(PrunePlan {
                            vault: self,
                            stamps,
                            objects,
                            bytes,
                            limit,
                        });
                    }
                }
                if parts == MAX_PARTITIONS {
                    return Err(Error::TooLarge);
                }
                parts *= 2;
            }
        }
    }

    impl PrunePlan<'_> {
        /// Count of unused objects selected for removal.
        pub fn objects(&self) -> usize {
            self.objects
        }

        /// Total logical bytes of the selected ciphertext.
        pub fn bytes(&self) -> u64 {
            self.bytes
        }

        fn checked_partition(&self, index: u8) -> Result<Vec<Candidate>> {
            let expected = self.stamps[index as usize];
            let (_, unused) =
                self.vault
                    .partition(index, self.stamps.len() as u8, self.limit, Some(expected))?;
            Ok(unused)
        }

        /// Permanently unlink only previewed objects with an exact trusted
        /// checkpoint. After interruption verify and prepare a fresh plan.
        pub fn apply(self, trusted: Checkpoint) -> Result<()> {
            if self.vault.checkpoint()? != trusted {
                return Err(Error::History);
            }
            let parts = self.stamps.len() as u8;
            // Recheck every stamp before any removal. When only one partition
            // is needed, its sweep can follow this check immediately.
            if parts > 1 {
                for i in 0..parts {
                    self.checked_partition(i)?;
                }
            }
            let mut started = false;
            for i in 0..parts {
                let result = self.checked_partition(i).and_then(|items| {
                    self.vault
                        .store
                        .sweep(&self.vault.state()?.revision, &items)?;
                    started |= !items.is_empty();
                    Ok(())
                });
                if let Err(error) = result {
                    if started || matches!(error, Error::CleanupIncomplete) {
                        self.vault.state = None;
                        return Err(Error::CleanupIncomplete);
                    }
                    return Err(error);
                }
            }
            Ok(())
        }
    }

    #[test]
    fn every_partition_is_rechecked_before_any_deletion() -> Result<()> {
        use crate::store::Store;
        use std::fs;
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("vault");
        let pw = b"disposable partition test";
        let mut vault = Vault::create(Local::create(&dir)?, pw)?;
        vault.add("kept", &[], 3, &b"abc"[..])?;
        let pin = vault.checkpoint()?;
        let names: Vec<_> = (0..12).map(|n| hex::encode([n; 32])).collect();
        for name in &names {
            vault.store.create(name, &[1; 99])?;
        }
        drop(vault);
        let mut vault = Vault::open(Local::open_for_maintenance(&dir)?, pw, Some(pin))?;
        // Force four partitions with three unused objects per partition.
        let plan = vault.prune_with_limit(6)?;
        assert_eq!(plan.stamps.len(), 4);
        assert_eq!((plan.objects(), plan.bytes()), (12, 12 * 99));
        let replacement = dir.join("replacement");
        fs::write(&replacement, [2; 99])?;
        fs::rename(replacement, dir.join(&names[11]))?;
        assert!(matches!(plan.apply(pin), Err(Error::Conflict)));
        assert!(names.iter().all(|name| dir.join(name).exists()));
        vault.prune_with_limit(6)?.apply(pin)?;
        assert!(names.iter().all(|name| !dir.join(name).exists()));
        assert!(vault.checkpoint()? == pin);
        vault.verify()
    }
}
