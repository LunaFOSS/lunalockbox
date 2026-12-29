use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::ops::Range;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Checkpoint, CipherId, Entry, Error, Query, Result,
    catalog::{MAX_ENTRIES, validate_namespace, validate_path},
    crypto::random,
    parallel,
    query::Index,
    snapshot::State,
    store::Store,
};

const CHUNK: usize = 1024 * 1024;

mod edit;
pub use edit::{Edit, TagMode};
mod tags;
pub use tags::ImportReport;
#[cfg(all(unix, feature = "local"))]
pub(crate) use tags::visit_rows;

mod query;
pub use query::Selection;
mod prune;
#[cfg(all(unix, feature = "local"))]
pub use prune::PrunePlan;
pub use prune::RemotePrunePlan;

/// One new file for [Vault::add_many]. The opener is called once, in input
/// order, after validating the complete catalog. It must return exactly `size`
/// bytes through its reader. Openers may be skipped if the batch fails.
pub struct Import<'a, F> {
    pub path: &'a str,
    pub tags: &'a [&'a str],
    pub size: u64,
    /// File modification time, if the input provides one.
    pub modified: Option<std::time::SystemTime>,
    pub open: F,
}

struct Chunk {
    name: String,
    aad: [u8; 72],
    len: usize,
}

impl Chunk {
    fn object_id(file: &Entry, index: u64) -> [u8; 32] {
        Sha256::new()
            .chain_update(file.id)
            .chain_update(index.to_le_bytes())
            .finalize()
            .into()
    }

    fn new(state: &State, file: &Entry, index: u64) -> Self {
        let mut aad = [0; 72];
        aad[..24].copy_from_slice(&state.keys.prefix[..24]);
        aad[24..56].copy_from_slice(&file.id);
        aad[56..64].copy_from_slice(&file.size.to_le_bytes());
        aad[64..].copy_from_slice(&index.to_le_bytes());
        let name = hex::encode(Self::object_id(file, index));
        let len = (file.size - index * CHUNK as u64).min(CHUNK as u64) as usize;
        Self { name, aad, len }
    }
}

// Decide whether publication can use the current file positions.
enum Update {
    Unchanged,
    IndexReady,
    RebuildIndex,
}

/// An unlocked, fixed snapshot. The store receives ciphertext only. Drop the
/// vault to lock it. Caller-owned passwords, queries and output need separate
/// cleanup. A failed publication revokes this session.
pub struct Vault<S> {
    // Fields drop in order. Release keys and metadata before provider teardown can block.
    state: Option<State>,
    store: S,
}

impl<S: Store> Vault<S> {
    /// Publish an empty v1 vault with the default cipher.
    pub fn create(store: S, password: &[u8]) -> Result<Self> {
        Self::create_with_cipher(store, password, CipherId::default())
    }

    /// Create a v1 vault with a fixed cipher for all keys, metadata and file chunks.
    pub fn create_with_cipher(store: S, password: &[u8], cipher: CipherId) -> Result<Self> {
        let state = State::create(&store, password, cipher)?;
        Ok(Self {
            store,
            state: Some(state),
        })
    }

    /// Authenticate the current metadata. Passing a trusted checkpoint also
    /// checks ancestry, up to 256 commits back. Without a checkpoint complete rollback may go undetected.
    /// Pass an owned zeroizing password to wipe that buffer after key derivation,
    /// before loading the catalog. Borrowed passwords remain the caller's responsibility.
    pub fn open(store: S, password: impl AsRef<[u8]>, trusted: Option<Checkpoint>) -> Result<Self> {
        let state = State::open(&store, password, trusted)?;
        Ok(Self {
            store,
            state: Some(state),
        })
    }

    fn state(&self) -> Result<&State> {
        self.state.as_ref().ok_or(Error::Closed)
    }

    /// The vault's authenticated cipher choice.
    pub fn cipher(&self) -> Result<CipherId> {
        Ok(self.state()?.keys.head.id())
    }

    /// Save this outside the vault to check future opens against this snapshot.
    pub fn checkpoint(&self) -> Result<Checkpoint> {
        Ok(self.state()?.checkpoint)
    }

    /// Reauthenticate and wrap the same master key under a new password.
    /// This advances the checkpoint without rewriting file chunks. An old
    /// head and the old password still grant access to the same master key.
    pub fn change_password(&mut self, current: &[u8], replacement: &[u8]) -> Result<()> {
        self.update(|state, _| {
            state.keys = state.keys.rewrap(current, replacement)?;
            Ok(Update::IndexReady)
        })
    }

    /// Entries are sorted by exact UTF-8 path. Directories are implicit.
    pub fn files(&self) -> Result<&[Entry]> {
        Ok(&self.state()?.files)
    }

    /// Get the exact tags on one file in ascending UTF-8 order.
    pub fn tags(&self, path: &str) -> Result<Vec<&str>> {
        let state = self.state()?;
        let mut names: Vec<_> = state
            .file(path)?
            .tags
            .iter()
            .map(|id| state.dict.name(id).ok_or(Error::Corrupt))
            .collect::<Result<_>>()?;
        names.sort_unstable();
        Ok(names)
    }

    /// Evaluate an expression without making any storage requests.
    pub fn search<'a>(&'a self, query: &Query) -> Result<impl Iterator<Item = &'a Entry> + 'a> {
        let state = self.state()?;
        Ok(state
            .index
            .search(query, &state.files, |name| state.dict.resolve(name)))
    }

    /// Count tags with an exact prefix using the in-memory posting counts.
    pub fn tag_counts(&self, prefix: &str) -> Result<std::collections::BTreeMap<&str, usize>> {
        let state = self.state()?;
        Ok(state
            .dict
            .names()
            .filter(|(tag, _)| tag.starts_with(prefix))
            .map(|(tag, id)| (tag, state.index.count(id)))
            .collect())
    }

    pub(crate) fn writable_files(&self) -> Result<&[Entry]> {
        let state = self.state()?;
        if !state.revision.is_writable() {
            return Err(Error::ReadOnly);
        }
        self.store.prepare_update()?;
        Ok(&state.files)
    }

    // During preflight only provisional dictionary slots may change. Complete
    // all fallible input and staging work before applying changes to the rows.
    fn update(&mut self, apply: impl FnOnce(&mut State, &S) -> Result<Update>) -> Result<()> {
        self.transaction(false, apply)
    }

    // A preview exercises ordinary catalog preflight, then discards provisional IDs.
    fn transaction(
        &mut self,
        preview: bool,
        apply: impl FnOnce(&mut State, &S) -> Result<Update>,
    ) -> Result<()> {
        if !preview {
            self.writable_files()?;
        }
        // Leave the session closed on unwind, failed rebuild or publication.
        let mut state = self.state.take().ok_or(Error::Closed)?;
        let result = match apply(&mut state, &self.store) {
            Err(Error::CommitUncertain) => return Err(Error::CommitUncertain),
            Err(error) => {
                state.dict.rollback();
                Err(error)
            }
            Ok(Update::Unchanged) => {
                state.dict.rollback();
                Ok(())
            }
            Ok(change) => {
                if matches!(change, Update::RebuildIndex) {
                    // Free the old postings before allocating another index.
                    drop(state.index);
                    state.index = Index::build(&state.files, state.dict.len())?;
                }
                state = state.advance(&self.store)?;
                Ok(())
            }
        };
        self.state = Some(state);
        result
    }

    /// Import one file. The input must end exactly at the declared size.
    /// A failed import may leave unreferenced ciphertext, never a partial entry.
    pub fn add(&mut self, path: &str, tags: &[&str], size: u64, source: impl Read) -> Result<()> {
        self.add_many([Import {
            path,
            tags,
            size,
            modified: None,
            open: || Ok(source),
        }])
    }

    /// Add all files in one snapshot. No files are opened until all metadata
    /// validates. A failure can leave orphaned ciphertext. On an uncertain
    /// publication reopen the vault to determine whether the batch took effect.
    pub fn add_many<'a, R: Read, F: FnOnce() -> Result<R>>(
        &mut self,
        imports: impl IntoIterator<Item = Import<'a, F>>,
    ) -> Result<()> {
        self.import_batch(false, |add| imports.into_iter().try_for_each(add))
    }

    // A streaming producer can release each row's tag strings as soon as we
    // intern them. No opener runs until the producer and namespace checks finish.
    pub(crate) fn import_batch<R: Read, F: FnOnce() -> Result<R>>(
        &mut self,
        preview: bool,
        prepare: impl FnOnce(&mut dyn FnMut(Import<'_, F>) -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        self.transaction(preview, |state, store| {
            let mut new = Vec::new();
            let mut sources = Vec::new();
            let mut size = state.size;
            prepare(&mut |item| {
                if state.files.len() + new.len() >= MAX_ENTRIES {
                    return Err(Error::TooLarge);
                }
                validate_path(item.path)?;
                if let Some(time) = item.modified {
                    i64::try_from(crate::catalog::nanos(time).div_euclid(1_000_000_000))
                        .map_err(|_| Error::TooLarge)?;
                }
                size.include(item.path, item.tags.len())?;
                new.push(Entry {
                    id: random()?,
                    path: item.path.into(),
                    size: item.size,
                    modified: item.modified.map(crate::catalog::nanos),
                    tags: state.dict.replace(item.tags)?,
                });
                sources.push(item.open);
                Ok(())
            })?;
            if new.is_empty() {
                return Ok(Update::Unchanged);
            }
            let mut final_rows: Vec<_> = state.files.iter().chain(&new).collect();
            final_rows.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            validate_namespace(final_rows)?;
            if preview {
                return Ok(Update::Unchanged);
            }
            for (file, open) in new.iter().zip(sources) {
                Self::stage(store, state, file, open()?)?;
            }
            for file in &new {
                state.pages.mark(file.path());
            }
            if state.files.is_empty() {
                state.files = new;
            } else {
                state.files.extend(new);
            }
            state.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            state.size = size;
            Ok(Update::RebuildIndex)
        })
    }

    fn stage(store: &S, state: &State, file: &Entry, mut source: impl Read) -> Result<()> {
        for index in 0..file.size.div_ceil(CHUNK as u64) {
            let chunk = Chunk::new(state, file, index);
            let mut plain = Zeroizing::new(Vec::with_capacity(
                chunk.len + state.keys.content.id().overhead(),
            ));
            plain.resize(chunk.len, 0);
            source.read_exact(&mut plain)?;
            let blob = state.keys.content.encrypt(&chunk.aad, plain)?;
            store.create(&chunk.name, &blob)?;
        }
        if source.read(&mut *Zeroizing::new([0u8; 1]))? != 0 {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    /// Replace a file's explicit tag set without transferring its contents.
    pub fn set_tags(&mut self, path: &str, tags: &[&str]) -> Result<()> {
        self.edit_many([Edit::SetTags { path, tags }])
    }

    /// Move a single file to a vacant path. Identity, chunks and tags survive.
    pub fn rename(&mut self, path: &str, destination: &str) -> Result<()> {
        self.edit_many([Edit::Rename { path, destination }])
    }

    /// Remove the entry from the new catalog. Chunks remain until separately reclaimed.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.edit_many([Edit::Remove { path }])
    }

    /// Change metadata in one snapshot, with at most one edit per original
    /// path. Destinations must be unique in the final catalog, so swaps work.
    /// A batch with no changes does not advance the checkpoint.
    pub fn edit_many<'a>(&mut self, edits: impl IntoIterator<Item = Edit<'a>>) -> Result<()> {
        self.update(|state, _| {
            let batch = edit::Batch::plan(state, |add| edits.into_iter().try_for_each(add))?;
            Ok(batch.apply(state))
        })
    }

    fn chunks(
        &self,
        file: &Entry,
        indices: Range<u64>,
        mut consume: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let state = self.state()?;
        let read = |store: &dyn Store, index| {
            let chunk = Chunk::new(state, file, index);
            let len = chunk.len + state.keys.content.id().overhead();
            let data = store.read(&chunk.name, len)?;
            if data.len() != len {
                return Err(Error::Corrupt);
            }
            state.keys.content.decrypt(&chunk.aad, data)
        };
        parallel::read(
            &self.store,
            indices,
            parallel::CHUNK_WORKERS,
            read,
            |chunk| consume(&chunk),
        )
    }

    /// Authenticated random access. On error the entire destination is cleared.
    /// On success the caller owns and must clear the returned plaintext.
    pub fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize> {
        let result = self.read_range(path, offset, out);
        if result.is_err() {
            out.zeroize();
        }
        result
    }

    fn read_range(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize> {
        let file = self.state()?.file(path)?;
        let len = file.size.saturating_sub(offset).min(out.len() as u64);
        if len == 0 {
            return Ok(0);
        }
        let indices = offset / CHUNK as u64..(offset + len).div_ceil(CHUNK as u64);
        let mut skip = (offset % CHUNK as u64) as usize;
        let mut n = 0;
        self.chunks(file, indices, |block| {
            let available = &block[skip..];
            skip = 0;
            let count = available.len().min(out.len() - n);
            out[n..n + count].copy_from_slice(&available[..count]);
            n += count;
            Ok(())
        })?;
        Ok(n)
    }

    pub(crate) fn stream(&self, file: &Entry, mut target: impl Write) -> Result<()> {
        self.chunks(file, 0..file.size.div_ceil(CHUNK as u64), |block| {
            Ok(target.write_all(block)?)
        })
    }

    /// Check stored metadata pages and authenticate all file chunks. Does not repair.
    pub fn verify(&self) -> Result<()> {
        let state = self.state()?;
        state.pages.verify(&self.store)?;
        for file in &state.files {
            self.stream(file, std::io::sink())?;
        }
        Ok(())
    }

    /// Export to a trusted directory. Never replace an existing destination.
    /// A crash during named staging can leave a private plaintext temporary file.
    #[cfg(all(unix, feature = "local"))]
    pub fn extract(&self, path: &str, dest: impl AsRef<std::path::Path>) -> Result<()> {
        let file = self.state()?.file(path)?;
        crate::export::export(dest.as_ref(), |target| {
            self.stream(file, &mut *target)?;
            file.restore_modified(target)
        })
    }
}
