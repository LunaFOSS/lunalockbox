//! Validate the entire batch against the original snapshot before changing any file.
use std::collections::HashSet;

use super::Update;
use crate::{
    Entry, Error, Result,
    catalog::{CatalogSize, Dictionary, validate_namespace, validate_path},
    snapshot::State,
};

const MAX_INCREMENTAL_EDITS: usize = 4096;

/// A change to an original path in the snapshot passed to [crate::Vault::edit_many].
#[derive(Clone, Copy)]
pub enum Edit<'a> {
    /// Add tags without affecting other tags. Already present tags are ignored.
    AddTags { path: &'a str, tags: &'a [&'a str] },
    /// Remove only the specified tags. Missing tags are ignored.
    RemoveTags { path: &'a str, tags: &'a [&'a str] },
    /// Replace the entire explicit tag set.
    SetTags { path: &'a str, tags: &'a [&'a str] },
    /// Move a file without rewriting its contents.
    Rename { path: &'a str, destination: &'a str },
    /// Remove the file from the current catalog, leaving chunk cleanup separate.
    Remove { path: &'a str },
}

impl<'a> Edit<'a> {
    fn path(self) -> &'a str {
        match self {
            Self::AddTags { path, .. }
            | Self::RemoveTags { path, .. }
            | Self::SetTags { path, .. }
            | Self::Rename { path, .. }
            | Self::Remove { path } => path,
        }
    }

    fn replacement(self, file: &Entry, dict: &mut Dictionary) -> Result<Option<Entry>> {
        let (path, tags) = match self {
            Self::Remove { .. } => return Ok(None),
            Self::Rename { destination, .. } => {
                validate_path(destination)?;
                (destination, file.tags.clone())
            }
            Self::SetTags { tags, .. } => (file.path(), dict.replace(tags)?),
            Self::AddTags { tags, .. } => (file.path(), dict.add_tags(&file.tags, tags)?),
            Self::RemoveTags { tags, .. } => (file.path(), dict.remove_tags(&file.tags, tags)?),
        };
        Ok(Some(Entry {
            path: path.into(),
            tags,
            id: file.id,
            size: file.size,
        }))
    }
}

pub(super) struct Batch {
    changes: Vec<(usize, Option<Entry>)>,
    structural: bool,
    size: CatalogSize,
}

impl Batch {
    pub(super) fn plan<'a>(
        state: &mut State,
        edits: impl IntoIterator<Item = Edit<'a>>,
    ) -> Result<Self> {
        let mut seen = HashSet::new();
        let mut changes = Vec::new();
        let mut structural = false;
        let mut kept = state.size;
        let mut added = CatalogSize::default();
        for edit in edits {
            let i = state.position(edit.path())?;
            // Even a no-op counts as an edit of this source.
            if !seen.insert(i) {
                return Err(Error::Conflict);
            }
            let file = &state.files[i];
            let next = edit.replacement(file, &mut state.dict)?;
            if let Some(row) = &next {
                if row.path == file.path && row.tags == file.tags {
                    continue;
                }
                added.include(row.path(), row.tags.len())?;
                structural |= row.path != file.path;
            } else {
                structural = true;
            }
            kept.exclude(file);
            changes.push((i, next));
        }
        let size = kept.combined(added)?;
        if structural {
            // Descending positions allow swap_remove without invalidating any
            // pending source. Use the same operation for the preview and commit.
            changes.sort_unstable_by_key(|&(i, _)| std::cmp::Reverse(i));
            let mut rows: Vec<_> = state.files.iter().collect();
            for (i, next) in &changes {
                replace_or_remove(&mut rows, *i, next.as_ref());
            }
            rows.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            validate_namespace(rows)?;
        }
        Ok(Self {
            changes,
            structural,
            size,
        })
    }

    // File positions stay valid for small tag-only changes. Otherwise the
    // caller must build a new index before publishing.
    pub(super) fn apply(self, state: &mut State) -> Update {
        if self.changes.is_empty() {
            return Update::Unchanged;
        }
        let rebuild = self.structural || self.changes.len() > MAX_INCREMENTAL_EDITS;
        for (i, next) in self.changes {
            let old = &state.files[i];
            state.pages.mark(old.path());
            if let Some(row) = &next {
                if row.path != old.path {
                    state.pages.mark(row.path());
                }
                if !rebuild {
                    state
                        .index
                        .update(i, &old.tags, &row.tags, state.dict.len());
                }
            }
            replace_or_remove(&mut state.files, i, next);
        }
        if self.structural {
            state.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        }
        state.size = self.size;
        if rebuild {
            Update::RebuildIndex
        } else {
            Update::IndexReady
        }
    }
}

fn replace_or_remove<T>(rows: &mut Vec<T>, i: usize, replacement: Option<T>) {
    if let Some(row) = replacement {
        rows[i] = row;
    } else {
        rows.swap_remove(i);
    }
}
