//! In-memory file rows and a stable, reusable ID for each distinct tag.
use crate::{Error, Result, tag_ids::TagIds, validate_tag};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet},
    sync::Arc,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Aggregate path budget, also used to bound directory transfers.
pub const MAX_PATH_BYTES: usize = 512 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_SLOTS: usize = 4 * 1024 * 1024;
// Bound the combined UTF-8 size of live and provisional tag names.
const MAX_LABEL_BYTES: usize = 1024 * 1024 * 1024;
const MAX_ASSIGNMENTS: usize = 400_000_000;
/// Maximum bytes in a single relative vault path.
pub const MAX_PATH: usize = 16 * 1024;
pub(crate) const MAX_COMPONENT: usize = 1024;
const MAX_TAGS: usize = u16::MAX as usize;
pub(crate) const DICT_ROWS: usize = 255;

/// Bound incoming rows as they arrive, before allocating their tag lists.
#[derive(Clone, Copy, Default)]
pub(crate) struct CatalogSize {
    path_bytes: usize,
    assignments: usize,
}

impl CatalogSize {
    pub(crate) fn include(&mut self, path: &str, tags: usize) -> Result<()> {
        *self = self.combined(Self {
            path_bytes: path.len(),
            assignments: tags,
        })?;
        Ok(())
    }

    // Each original row can be edited only once. Count replacements separately
    // so a valid swap never exceeds the budget partway through the batch.
    pub(crate) fn exclude(&mut self, row: &Entry) {
        self.path_bytes -= row.path.len();
        self.assignments -= row.tags.len();
    }

    pub(crate) fn combined(mut self, other: Self) -> Result<Self> {
        if other.path_bytes > MAX_PATH_BYTES - self.path_bytes
            || other.assignments > MAX_ASSIGNMENTS - self.assignments
        {
            return Err(Error::TooLarge);
        }
        self.path_bytes += other.path_bytes;
        self.assignments += other.assignments;
        Ok(self)
    }
}

/// A file in the unlocked session. Resolve names with [crate::Vault::tags].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub(crate) id: [u8; 32],
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) modified: Option<i128>,
    pub(crate) tags: TagIds,
}

pub(crate) fn nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

pub(crate) fn system_time(value: i128) -> Option<SystemTime> {
    let n = value.unsigned_abs();
    let d = Duration::new(
        (n / 1_000_000_000).try_into().ok()?,
        (n % 1_000_000_000) as u32,
    );
    if value < 0 {
        UNIX_EPOCH.checked_sub(d)
    } else {
        UNIX_EPOCH.checked_add(d)
    }
}

impl Entry {
    /// Opaque vault-local identity, stable across moves and tag changes.
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Original source modification time when supplied at import.
    pub fn modified(&self) -> Option<SystemTime> {
        self.modified.and_then(system_time)
    }

    /// Exact signed nanoseconds since the Unix epoch, including times outside the host's range.
    pub fn modified_nanos(&self) -> Option<i128> {
        self.modified
    }

    #[cfg(all(unix, feature = "local"))]
    pub(crate) fn restore_modified(&self, output: &std::fs::File) -> Result<()> {
        if self.modified.is_some() {
            output.set_modified(self.modified().ok_or(Error::Unsupported)?)?;
        }
        Ok(())
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

#[derive(PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
struct Name {
    text: String,
}

// Look up a borrowed string while sharing one wiping allocation with the slot table.
#[derive(Hash, Eq, PartialEq)]
struct NameKey(Arc<Name>);

impl Borrow<str> for NameKey {
    fn borrow(&self) -> &str {
        &self.0.text
    }
}

pub(crate) struct Dictionary {
    label_bytes: usize,
    names: HashMap<NameKey, u32>,
    slots: Vec<Option<Arc<Name>>>,
    free: Vec<u32>,
    // Newly allocated IDs are provisional until input validation and staging succeed.
    added: Vec<(u32, bool)>,
}

impl Dictionary {
    pub(crate) fn new() -> Self {
        Self {
            names: HashMap::new(),
            label_bytes: 0,
            slots: Vec::new(),
            free: Vec::new(),
            added: Vec::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    pub(crate) fn resolve(&self, name: &str) -> Option<u32> {
        self.names.get(name).copied()
    }

    pub(crate) fn name(&self, id: u32) -> Option<&str> {
        self.slots
            .get(id as usize)?
            .as_ref()
            .map(|s| s.text.as_str())
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = (&str, u32)> {
        self.names
            .iter()
            .map(|(name, id)| (name.0.text.as_str(), *id))
    }

    pub(crate) fn load(&mut self, name: &str) -> Result<()> {
        let id = self.len() as u32;
        if name.is_empty() {
            self.free.push(id);
            self.slots.push(None);
        } else {
            if self.resolve(name).is_some() {
                return Err(Error::Corrupt);
            }
            validate_tag(name).map_err(|_| Error::Corrupt)?;
            self.check_space(name)?;
            self.insert(id, name);
        }
        Ok(())
    }

    fn check_space(&self, name: &str) -> Result<()> {
        if name.len() > MAX_LABEL_BYTES - self.label_bytes {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    fn insert(&mut self, id: u32, name: &str) {
        self.label_bytes += name.len();
        let key = Arc::new(Name { text: name.into() });
        self.names.insert(NameKey(key.clone()), id);
        if id as usize == self.len() {
            self.slots.push(Some(key));
        } else {
            self.slots[id as usize] = Some(key);
        }
    }

    fn encode_tags(&mut self, names: &[&str], create: bool) -> Result<Zeroizing<Vec<u32>>> {
        if names.len() > MAX_TAGS {
            return Err(Error::TooLarge);
        }
        let mut ids = Zeroizing::new(Vec::with_capacity(names.len()));
        for &name in names {
            if name.len() > crate::query::MAX_TAG_BYTES {
                return Err(Error::TooLarge);
            }
            if let Some(id) = self.resolve(name) {
                ids.push(id);
                continue;
            }
            validate_tag(name)?;
            if !create {
                continue;
            }
            self.check_space(name)?;
            let id = self.free.pop().unwrap_or(self.len() as u32);
            if id as usize >= MAX_SLOTS {
                return Err(Error::TooLarge);
            }
            self.added.push((id, id as usize == self.len()));
            self.insert(id, name);
            ids.push(id);
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub(crate) fn replace(&mut self, names: &[&str]) -> Result<TagIds> {
        let tags = self.encode_tags(names, true)?;
        if tags.windows(2).any(|p| p[0] == p[1]) {
            return Err(Error::InvalidInput);
        }
        Ok(TagIds::new(&tags))
    }

    pub(crate) fn add_tags(&mut self, current: &TagIds, names: &[&str]) -> Result<TagIds> {
        let mut added = self.encode_tags(names, true)?;
        added.dedup();
        let mut next = Zeroizing::new(Vec::with_capacity(current.len() + added.len()));
        next.extend(current.iter());
        next.extend_from_slice(&added);
        next.sort_unstable();
        next.dedup();
        if next.len() > MAX_TAGS {
            return Err(Error::TooLarge);
        }
        Ok(TagIds::new(&next))
    }

    pub(crate) fn remove_tags(&mut self, current: &TagIds, names: &[&str]) -> Result<TagIds> {
        let removed = self.encode_tags(names, false)?;
        // Allocate once at the original size. Never grow a buffer containing tag IDs.
        let mut next = Zeroizing::new(Vec::with_capacity(current.len()));
        next.extend(
            current
                .iter()
                .filter(|id| removed.binary_search(id).is_err()),
        );
        Ok(TagIds::new(&next))
    }

    fn retire(&mut self, id: u32) {
        if let Some(name) = self.slots[id as usize].take() {
            self.label_bytes -= name.text.len();
            self.names.remove(name.text.as_str());
            self.free.push(id);
        }
    }

    pub(crate) fn rollback(&mut self) {
        while let Some((id, extended)) = self.added.pop() {
            self.retire(id);
            if extended {
                self.slots.pop();
                self.free.pop();
            }
        }
    }

    // Retire names only after all edits have updated the index. Their slots
    // are available to later batches without renumbering unrelated files.
    pub(crate) fn finish(&mut self, in_use: impl Fn(u32) -> bool) -> HashSet<usize> {
        let mut dirty = HashSet::new();
        for (id, _) in self.added.drain(..) {
            dirty.insert(id as usize / DICT_ROWS);
        }
        for id in 0..self.len() as u32 {
            if self.slots[id as usize].is_some() && !in_use(id) {
                self.retire(id);
                dirty.insert(id as usize / DICT_ROWS);
            }
        }
        if self.names.is_empty() {
            *self = Self::new();
        }
        dirty
    }
}

pub fn validate_path(path: &str) -> Result<()> {
    if path.len() > MAX_PATH {
        return Err(Error::TooLarge);
    }
    if path.chars().any(char::is_control)
        || path.split('/').any(|p| {
            matches!(p, "" | "." | "..")
                || p.len() > MAX_COMPONENT
                || p.eq_ignore_ascii_case(crate::store::HEAD)
        })
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

// Folder transfers use an empty prefix for the root and an exact component
// boundary everywhere else, so "art" never includes "artists".
pub(crate) fn folder_prefix(path: &str) -> Result<Zeroizing<String>> {
    if path.is_empty() {
        return Ok(Zeroizing::default());
    }
    validate_path(path)?;
    Ok(Zeroizing::new([path, "/"].concat()))
}

// The prefix is empty or ends in a slash. Descendants are contiguous.
pub(crate) fn in_folder<'a>(files: &'a [Entry], prefix: &str) -> &'a [Entry] {
    let first = files.partition_point(|entry| entry.path() < prefix);
    let rest = &files[first..];
    &rest[..rest.partition_point(|entry| entry.path().starts_with(prefix))]
}

// Input is in final path order. Check across all page boundaries too.
pub(crate) fn validate_namespace<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Result<()> {
    let mut ids = HashSet::new();
    let mut paths = HashSet::new();
    let mut previous = None;
    for file in entries {
        let path = file.path();
        if previous.is_some_and(|p| p >= path)
            || !ids.insert(&file.id)
            || path
                .match_indices('/')
                .any(|(i, _)| paths.contains(&path[..i]))
        {
            return Err(Error::Conflict);
        }
        paths.insert(path);
        previous = Some(path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_limits_apply_to_the_final_batch_without_overflow() -> Result<()> {
        let mut size = CatalogSize {
            path_bytes: MAX_PATH_BYTES,
            assignments: MAX_ASSIGNMENTS,
        };
        assert!(matches!(size.include("a", 0), Err(Error::TooLarge)));
        assert!(matches!(size.include("", 1), Err(Error::TooLarge)));
        assert!(matches!(size.include("", usize::MAX), Err(Error::TooLarge)));

        let row = Entry {
            id: [1; 32],
            path: "ab".into(),
            size: 0,
            modified: None,
            tags: TagIds::new(&[1, 2]),
        };
        size.exclude(&row);
        let mut changed = CatalogSize::default();
        changed.include("cd", 2)?;
        let full = size.combined(changed)?;
        assert_eq!(full.path_bytes, MAX_PATH_BYTES);
        assert_eq!(full.assignments, MAX_ASSIGNMENTS);
        changed.include("e", 0)?;
        assert!(matches!(size.combined(changed), Err(Error::TooLarge)));
        Ok(())
    }

    #[test]
    fn paths_and_identifiers_are_unique_across_pages() {
        let path = format!("{}é", "a".repeat(1022));
        assert!(validate_path(&path).is_ok());
        assert!(validate_path(&format!("{path}b")).is_err());
        assert!(matches!(
            validate_path(&"a/".repeat(8193)),
            Err(Error::TooLarge)
        ));
        for value in [
            "",
            "..",
            "/a",
            "a//b",
            "a/./b",
            "a/../b",
            "a/b/",
            "a/head.llb",
            "Head.LLB/notes",
            "control\u{1b}",
        ] {
            assert!(validate_path(value).is_err());
        }
        validate_path("C:x/a\\b/春の風景.jpg").unwrap();
        let entry = |id, path: &str| Entry {
            id: [id; 32],
            path: path.into(),
            size: 0,
            modified: None,
            tags: TagIds::default(),
        };
        for (id, name) in [(1, "b"), (2, "a"), (2, "a/child"), (2, "A")] {
            assert!(matches!(
                validate_namespace(&[entry(1, "a"), entry(id, name)]),
                Err(Error::Conflict)
            ));
        }
        assert!(validate_namespace(&[entry(1, "a"), entry(2, "a."), entry(3, "a/b")]).is_err());
    }

    #[test]
    fn label_budget_includes_provisional_names_until_rollback() -> Result<()> {
        let mut dict = Dictionary::new();
        dict.label_bytes = MAX_LABEL_BYTES - 2;
        assert!(matches!(dict.replace(&["é", "a"]), Err(Error::TooLarge)));
        assert_eq!(dict.label_bytes, MAX_LABEL_BYTES);
        dict.rollback();
        assert_eq!(dict.label_bytes, MAX_LABEL_BYTES - 2);
        dict.load("ab")?;
        assert!(matches!(dict.load("c"), Err(Error::TooLarge)));
        Ok(())
    }

    #[test]
    fn rollback_restores_recycled_and_new_slots_and_limits_spare_capacity() -> Result<()> {
        let mut dict = Dictionary::new();
        dict.replace(&["a", "b", "c"])?;
        assert_eq!(dict.finish(|id| id != 2), HashSet::from([0]));
        assert!(
            dict.replace(&["replacement", "extension", "invalid\0"])
                .is_err()
        );
        dict.rollback();
        assert_eq!(dict.len(), 3);
        assert_eq!(dict.label_bytes, 2);
        assert!(dict.name(2).is_none());
        assert!(dict.finish(|_| true).is_empty());
        let tags = dict.add_tags(&TagIds::default(), &vec!["new"; MAX_TAGS])?;
        assert!(tags.iter().eq([2]));
        assert!(tags.encoded().len() <= 2);
        let tags = dict.remove_tags(&tags, &["new"])?;
        assert_eq!(tags.encoded().len(), 0);
        Ok(())
    }
}
