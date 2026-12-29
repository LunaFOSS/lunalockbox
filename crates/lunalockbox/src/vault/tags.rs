//! Common preflight for tag rows. Resolve paths exactly, never by basename.
use super::{Edit, TagMode, Update, Vault, edit::Batch};
use crate::{
    Error, MAX_PATH_BYTES, Result,
    catalog::{MAX_ENTRIES, folder_prefix, in_folder},
    store::Store,
    validate_path, validate_tag,
};
use zeroize::Zeroizing;

/// Counts only. A preview never uploads data or publishes a revision.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Files that would be imported or changed, excluding no-ops.
    pub files: usize,
    pub matched: usize,
    pub missing: usize,
    pub unlisted: usize,
    pub duplicates_removed: u64,
    /// Hidden files or whole hidden directories skipped at scan time.
    pub hidden: usize,
    /// Entries skipped in listed-only mode because they cannot be imported.
    pub unsupported: usize,
}

pub(crate) fn visit_rows(
    rows: impl IntoIterator<Item = Result<(String, Vec<String>)>>,
    report: &mut ImportReport,
    mut apply: impl FnMut(&str, &[&str]) -> Result<bool>,
) -> Result<()> {
    let mut budget = MAX_PATH_BYTES;
    for (index, row) in rows.into_iter().enumerate() {
        let row = Zeroizing::new(row?);
        if index >= MAX_ENTRIES || row.1.len() > u16::MAX as usize {
            return Err(Error::TooLarge);
        }
        validate_path(&row.0)?;
        budget = budget.checked_sub(row.0.len()).ok_or(Error::TooLarge)?;
        let mut tags = Vec::with_capacity(row.1.len());
        for tag in &row.1 {
            validate_tag(tag)?;
            tags.push(tag.as_str());
        }
        tags.sort_unstable();
        tags.dedup();
        report.duplicates_removed += (row.1.len() - tags.len()) as u64;
        if apply(&row.0, &tags)? {
            report.matched += 1;
        } else {
            report.missing += 1;
        }
    }
    Ok(())
}

impl<S: Store> Vault<S> {
    /// Apply a fallible stream of (relative path, exact labels) to existing files
    /// in one commit. Files absent from the manifest stay unchanged, even in
    /// replace mode. Strict mode rejects any missing target.
    pub fn import_tags(
        &mut self,
        prefix: &str,
        rows: impl IntoIterator<Item = Result<(String, Vec<String>)>>,
        mode: TagMode,
        strict: bool,
        preview: bool,
    ) -> Result<ImportReport> {
        let prefix = folder_prefix(prefix)?;
        let mut report = ImportReport::default();
        self.transaction(preview, |state, _| {
            let batch = Batch::plan(state, |edit| {
                visit_rows(rows, &mut report, |relative, tags| {
                    let path = Zeroizing::new([prefix.as_str(), relative].concat());
                    validate_path(&path)?;
                    let change = match mode {
                        TagMode::Add => Edit::AddTags { path: &path, tags },
                        TagMode::Remove => Edit::RemoveTags { path: &path, tags },
                        TagMode::Replace => Edit::SetTags { path: &path, tags },
                    };
                    match edit(change) {
                        Err(Error::NotFound) => Ok(false),
                        other => other.map(|()| true),
                    }
                })
            })?;
            if strict && report.missing > 0 {
                return Err(Error::NotFound);
            }
            report.unlisted = in_folder(&state.files, &prefix).len() - report.matched;
            report.files = batch.len();
            Ok(if preview {
                Update::Unchanged
            } else {
                batch.apply(state)
            })
        })?;
        Ok(report)
    }
}
