//! The encrypted head commits to the complete ordered set of live pages.
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    CipherId, Entry, Error, Result,
    catalog::{self, CatalogSize, Dictionary},
    crypto::Keys,
    pages::Pages,
    query::Index,
    store::{HEAD_LIMIT, Revision, Store},
};

const MAX_TRANSITIONS: u64 = 256;
pub(crate) const MAX_ANCESTRY: usize = MAX_TRANSITIONS as usize * 32;

/// A trusted, externally retained head identifier. It grants no access.
/// Protection starts at the point the caller obtains a trustworthy checkpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    generation: u64,
    digest: [u8; 32],
}

impl Checkpoint {
    pub(crate) fn matches_head(self, head: &[u8]) -> bool {
        Sha256::digest(head)[..] == self.digest
    }

    /// The initial head is generation one. Generations alone cannot
    /// distinguish competing histories, so retain the full checkpoint.
    pub fn generation(self) -> u64 {
        self.generation
    }

    /// Save a new private checkpoint file outside the vault. Never overwrite
    /// an earlier token, even when another client creates the same path.
    #[cfg(all(unix, feature = "local"))]
    pub fn save_new(self, path: impl AsRef<std::path::Path>) -> Result<()> {
        use std::io::Write;
        crate::export::export(path.as_ref(), |file| {
            let token = Zeroizing::new(self.to_hex());
            Ok(writeln!(file, "{}", token.as_str())?)
        })
    }

    /// A client can retain this token in a private location outside the vault.
    pub fn to_hex(self) -> String {
        let mut buf = [0; 40];
        buf[..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..].copy_from_slice(&self.digest);
        hex::encode(buf)
    }

    /// Parse exactly one saved checkpoint.
    pub fn from_hex(s: &str) -> Result<Self> {
        let mut buf = [0; 40];
        hex::decode_to_slice(s, &mut buf).map_err(|_| Error::InvalidInput)?;
        let (num, hash) = buf.split_first_chunk::<8>().ok_or(Error::InvalidInput)?;
        let generation = u64::from_le_bytes(*num);
        let digest = hash.try_into().map_err(|_| Error::InvalidInput)?;
        if generation == 0 || digest == [0; 32] {
            return Err(Error::InvalidInput);
        }
        Ok(Self { generation, digest })
    }
}

pub(crate) struct State {
    pub(crate) keys: Keys,
    pub(crate) revision: Revision,
    pub(crate) checkpoint: Checkpoint,
    pub(crate) files: Vec<Entry>,
    pub(crate) dict: Dictionary,
    pub(crate) pages: Pages,
    pub(crate) index: Index,
    pub(crate) size: CatalogSize,
    ancestors: Zeroizing<Vec<u8>>,
}

// The generation fixes the exact length of the digest list. The first
// digest is the immediate predecessor, even across password changes.
type DecodedHead<'a> = (Checkpoint, Zeroizing<Vec<u8>>, &'a [u8]);

fn decode(plain: &[u8], digest: [u8; 32], trusted: Option<Checkpoint>) -> Result<DecodedHead<'_>> {
    let (number, rest) = plain.split_first_chunk::<8>().ok_or(Error::Corrupt)?;
    let generation = u64::from_le_bytes(*number);
    let count = generation
        .checked_sub(1)
        .ok_or(Error::Corrupt)?
        .min(MAX_TRANSITIONS);
    let (ancestors, catalog) = rest
        .split_at_checked(count as usize * 32)
        .ok_or(Error::Corrupt)?;
    let digests = ancestors.as_chunks::<32>().0;
    if digests.contains(&[0; 32]) {
        return Err(Error::Corrupt);
    }
    if let Some(pin) = trusted {
        let distance = generation
            .checked_sub(pin.generation)
            .ok_or(Error::History)?;
        let observed = match distance {
            0 => &digest,
            1..=MAX_TRANSITIONS => &digests[distance as usize - 1],
            _ => return Err(Error::TooLarge),
        };
        if *observed != pin.digest {
            return Err(Error::History);
        }
    }
    if generation == 1 && catalog != [0; 8] {
        return Err(Error::Corrupt);
    }
    Ok((
        Checkpoint { generation, digest },
        Zeroizing::new(ancestors.to_vec()),
        catalog,
    ))
}

impl State {
    pub(crate) fn position(&self, path: &str) -> Result<usize> {
        self.files
            .binary_search_by(|e| e.path().cmp(path))
            .map_err(|_| Error::NotFound)
    }

    pub(crate) fn file(&self, path: &str) -> Result<&Entry> {
        Ok(&self.files[self.position(path)?])
    }

    pub(crate) fn create(store: &impl Store, password: &[u8], id: CipherId) -> Result<Self> {
        let keys = Keys::create(password, id)?;
        store.prepare_create()?;
        Self {
            keys,
            revision: Revision::read_only(),
            checkpoint: Checkpoint {
                generation: 0,
                digest: [0; 32],
            },
            dict: Dictionary::new(),
            files: vec![],
            index: Index::build(&[], 0)?,
            pages: Pages::default(),
            ancestors: Zeroizing::default(),
            size: CatalogSize::default(),
        }
        .advance(store)
    }

    pub(crate) fn advance(mut self, store: &impl Store) -> Result<Self> {
        let generation = self
            .checkpoint
            .generation
            .checked_add(1)
            .ok_or(Error::TooLarge)?;
        let expected = (generation > 1).then_some(&self.revision);
        let mut ancestors = Zeroizing::new(Vec::with_capacity(MAX_ANCESTRY));
        if generation > 1 {
            ancestors.extend_from_slice(&self.checkpoint.digest);
            ancestors
                .extend_from_slice(&self.ancestors[..self.ancestors.len().min(MAX_ANCESTRY - 32)]);
        }
        let dirty = self.dict.finish(|id| self.index.count(id) != 0);
        self.pages
            .write_dictionary(store, &self.keys, &self.dict, &dirty)?;
        self.pages.write_files(store, &self.keys, &self.files)?;
        let plain =
            self.pages
                .metadata(generation, &ancestors, self.dict.len(), self.files.len())?;
        let encrypted = self.keys.head.encrypt(&self.keys.prefix, plain)?;
        let head = [&*self.keys.prefix, &encrypted].concat();
        debug_assert!(head.len() <= HEAD_LIMIT);
        let digest = Sha256::digest(&head).into();
        let revision = store.publish(expected, &head)?;
        if !revision.is_writable() || Some(&revision) == expected {
            return Err(Error::CommitUncertain);
        }
        self.revision = revision;
        self.checkpoint = Checkpoint { generation, digest };
        self.ancestors = ancestors;
        Ok(self)
    }

    pub(crate) fn open(
        store: &impl Store,
        password: impl AsRef<[u8]>,
        trusted: Option<Checkpoint>,
    ) -> Result<Self> {
        let (head, revision) = store.head(HEAD_LIMIT)?;
        let keys = Keys::open(password.as_ref(), &head)?;
        drop(password);
        let digest = Sha256::digest(&head).into();
        let mut head = Zeroizing::new(head);
        let record = &mut head[keys.prefix.len()..];
        let len = keys.head.open(&keys.prefix, record)?;
        let (checkpoint, ancestors, manifest) = decode(&record[..len], digest, trusted)?;
        let (pages, dict, files, size) = Pages::open(store, &keys, manifest)?;
        catalog::validate_namespace(&files).map_err(|_| Error::Corrupt)?;
        let index = Index::build(&files, dict.len())?;
        if dict.names().any(|(_, id)| index.count(id) == 0) {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            keys,
            revision,
            checkpoint,
            ancestors,
            pages,
            dict,
            files,
            index,
            size,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_fixes_the_exact_number_of_prior_digests() {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&1u64.to_le_bytes());
        assert!(decode(&bytes, [1; 32], None).is_ok());
        bytes[8] = 1;
        assert!(decode(&bytes, [1; 32], None).is_err());
        for generation in [0u64, 2, u64::MAX] {
            bytes[..8].copy_from_slice(&generation.to_le_bytes());
            assert!(decode(&bytes, [1; 32], None).is_err());
        }
        let mut next = 2u64.to_le_bytes().to_vec();
        next.extend_from_slice(&[0; 40]);
        assert!(decode(&next, [1; 32], None).is_err());
        next[8] = 7;
        assert!(decode(&next, [1; 32], None).is_ok());
    }

    #[test]
    fn checkpoints_require_a_complete_nonzero_pair() {
        let mut id = Checkpoint {
            generation: u64::MAX,
            digest: [7; 32],
        };
        let token = id.to_hex();
        assert!(Checkpoint::from_hex(&token).unwrap() == id);
        for s in [&token[..78], &format!("{token}00"), &"z".repeat(80)] {
            assert!(Checkpoint::from_hex(s).is_err());
        }
        id.generation = 0;
        assert!(Checkpoint::from_hex(&id.to_hex()).is_err());
        id.generation = 1;
        id.digest = [0; 32];
        assert!(Checkpoint::from_hex(&id.to_hex()).is_err());
    }
}
