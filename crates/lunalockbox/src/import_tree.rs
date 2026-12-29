//! Scan one trusted, stable source tree before opening file contents.
use std::collections::HashMap;
use std::io::{self, Read};
use std::path::Path;

use cap_std::fs::{Dir, File, Metadata, MetadataExt};
use rustix::fs::{self, Mode, OFlags};
use zeroize::Zeroizing;

use crate::{
    Error, Import, ImportReport, MAX_PATH_BYTES, Result, Vault,
    catalog::{MAX_ENTRIES, folder_prefix},
    store::{HEAD, Store},
    validate_path,
    vault::visit_rows,
};

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

// Walk one component per open so NOFOLLOW also protects intermediate
// directories. Descendant names are validated before they enter the work list.
fn directory(mut base: Dir, path: &Path) -> Result<Dir> {
    for component in path.components() {
        let fd = fs::openat(
            &base,
            component.as_os_str(),
            READ | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|_| Error::Unavailable)?;
        base = Dir::from_std_file(fd.into());
    }
    Ok(base)
}

/// Tree imports default to including unlisted files without tags and reporting
/// missing rows. Strict mode requires an exact match. Hidden means dot-prefixed.
#[derive(Clone, Copy, Debug, Default)]
pub struct TreeOptions {
    pub exclude_hidden: bool,
    /// Import matching regular files only. Skip unsupported entries without
    /// following links. A vault marker still aborts the entire scan.
    pub listed_only: bool,
    pub strict: bool,
    pub dry_run: bool,
}

struct Source {
    path: Zeroizing<String>,
    metadata: Metadata,
}

impl Source {
    fn matches(&self, m: &Metadata) -> bool {
        let old = &self.metadata;
        m.is_file()
            && m.dev() == old.dev()
            && m.ino() == old.ino()
            && m.len() == old.len()
            && (m.mtime(), m.mtime_nsec()) == (old.mtime(), old.mtime_nsec())
            && (m.ctime(), m.ctime_nsec()) == (old.ctime(), old.ctime_nsec())
    }

    fn open(&self, root: &Dir, skip: usize) -> Result<CheckedFile<'_>> {
        let path = &self.path[skip..];
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = directory(root.try_clone()?, Path::new(parent))?;
        let fd = fs::openat(&dir, name, READ, Mode::empty()).map_err(|_| Error::Unavailable)?;
        let file = File::from_std(fd.into());
        if !self.matches(&file.metadata()?) {
            return Err(Error::Unavailable);
        }
        Ok(CheckedFile { file, source: self })
    }
}

struct CheckedFile<'a> {
    file: File,
    source: &'a Source,
}

impl Read for CheckedFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        // The importer's final EOF probe also checks same-length edits.
        if n == 0 && !self.source.matches(&self.file.metadata()?) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(n)
    }
}

fn scan(
    root: &Dir,
    prefix: &str,
    options: TreeOptions,
    report: &mut ImportReport,
) -> Result<Vec<Source>> {
    let mut files = Vec::new();
    let mut pending = vec![Zeroizing::new(String::new())];
    let mut bytes = 0;
    while let Some(relative) = pending.pop() {
        bytes -= relative.len();
        let dir = directory(root.try_clone()?, Path::new(relative.as_str()))?;
        for item in dir.entries()? {
            let name = item?.file_name();
            if options.exclude_hidden && name.as_encoded_bytes().starts_with(b".") {
                report.hidden = report.hidden.checked_add(1).ok_or(Error::TooLarge)?;
                continue;
            }
            if name.eq_ignore_ascii_case(HEAD) {
                return Err(Error::InvalidInput);
            }
            let metadata = dir.symlink_metadata(&name)?;
            let entry_path = || {
                if !metadata.is_file() && !metadata.is_dir() {
                    return Err(Error::InvalidInput);
                }
                let name = name.to_str().ok_or(Error::InvalidInput)?;
                let path = Zeroizing::new([prefix, relative.as_str(), name].concat());
                validate_path(&path)?;
                Ok(path)
            };
            let path = match entry_path() {
                Ok(path) => path,
                Err(_) if options.listed_only => {
                    report.unsupported =
                        report.unsupported.checked_add(1).ok_or(Error::TooLarge)?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            if metadata.is_dir() {
                let child = Zeroizing::new([&path[prefix.len()..], "/"].concat());
                bytes += child.len();
                pending.push(child);
            } else {
                if files.len() == MAX_ENTRIES {
                    return Err(Error::TooLarge);
                }
                bytes += path.len();
                files.push(Source { path, metadata });
            }
            if bytes > MAX_PATH_BYTES || pending.len() > MAX_ENTRIES {
                return Err(Error::TooLarge);
            }
        }
    }
    Ok(files)
}

impl<S: Store> Vault<S> {
    /// Import a stable directory without following links. Empty directories
    /// have no catalog entry. A blank prefix selects the vault root.
    pub fn import_tree(
        &mut self,
        source: impl AsRef<Path>,
        prefix: &str,
        tags: &[&str],
    ) -> Result<usize> {
        Ok(self
            .import_tree_with(source, prefix, tags, TreeOptions::default())?
            .files)
    }

    /// Import or preview a tree with shared tags, optionally excluding dotfiles.
    pub fn import_tree_with(
        &mut self,
        source: impl AsRef<Path>,
        prefix: &str,
        tags: &[&str],
        options: TreeOptions,
    ) -> Result<ImportReport> {
        if options.listed_only || options.strict {
            return Err(Error::InvalidInput);
        }
        self.import_tree_rows(source.as_ref(), prefix, tags, None, options)
    }

    /// Import a tree with optional per-file labels in any order. Unlisted files
    /// are imported untagged. Prefer [Self::import_tree_tagged_with] for counts.
    pub fn import_tree_tagged(
        &mut self,
        source: impl AsRef<Path>,
        prefix: &str,
        rows: impl IntoIterator<Item = Result<(String, Vec<String>)>>,
    ) -> Result<usize> {
        Ok(self
            .import_tree_tagged_with(source, prefix, rows, TreeOptions::default())?
            .files)
    }

    /// Match manifest rows to a trusted scan. Never use a manifest path to open
    /// a file. All path matching and metadata validation precedes any upload.
    pub fn import_tree_tagged_with(
        &mut self,
        source: impl AsRef<Path>,
        prefix: &str,
        rows: impl IntoIterator<Item = Result<(String, Vec<String>)>>,
        options: TreeOptions,
    ) -> Result<ImportReport> {
        self.import_tree_rows(
            source.as_ref(),
            prefix,
            &[],
            Some(&mut rows.into_iter()),
            options,
        )
    }

    fn import_tree_rows(
        &mut self,
        source: &Path,
        prefix: &str,
        shared: &[&str],
        rows: Option<&mut dyn Iterator<Item = Result<(String, Vec<String>)>>>,
        options: TreeOptions,
    ) -> Result<ImportReport> {
        if !options.dry_run {
            self.writable_files()?;
        }
        if source.as_os_str().is_empty() || (options.strict && options.listed_only) {
            return Err(Error::InvalidInput);
        }
        let base = folder_prefix(prefix)?;
        let skip = base.len();
        let cwd = Dir::open_ambient_dir(".", cap_std::ambient_authority())?;
        let root = directory(cwd, source)?;
        let mut report = ImportReport::default();
        let files = scan(&root, &base, options, &mut report)?;
        let root = &root;
        self.import_batch(options.dry_run, |add| {
            let mut stage = |i: usize, tags: &[&str]| {
                let file = &files[i];
                add(Import {
                    path: &file.path,
                    size: file.metadata.len(),
                    modified: file.metadata.modified().ok().map(|t| t.into_std()),
                    tags,
                    open: move || file.open(root, skip),
                })
            };
            if let Some(rows) = rows {
                let mut pending: HashMap<_, _> = files
                    .iter()
                    .enumerate()
                    .map(|(i, file)| (&file.path[skip..], Some(i)))
                    .collect();
                visit_rows(rows, &mut report, |path, tags| {
                    let Some(slot) = pending.get_mut(path) else {
                        return Ok(false);
                    };
                    stage(slot.take().ok_or(Error::InvalidInput)?, tags)?;
                    Ok(true)
                })?;
                report.unlisted = files.len() - report.matched;
                if options.strict && (report.unlisted != 0 || report.missing != 0) {
                    return Err(Error::NotFound);
                }
                report.files = report.matched;
                if !options.listed_only {
                    for file in pending.into_values().flatten() {
                        stage(file, &[])?;
                        report.files += 1;
                    }
                }
            } else {
                for i in 0..files.len() {
                    stage(i, shared)?;
                }
                report.files = files.len();
            }
            Ok(())
        })?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn reopen_rejects_replacements_and_checks_the_open_file_again_at_eof() -> Result<()> {
        let temp = tempdir()?;
        let root = Dir::open_ambient_dir(temp.path(), cap_std::ambient_authority())?;
        root.create_dir("dir")?;
        root.write("dir/file", b"ab")?;
        let files = scan(
            &root,
            "",
            TreeOptions::default(),
            &mut ImportReport::default(),
        )?;
        assert_eq!(files.len(), 1);
        let file = &files[0];
        let mut reader = file.open(&root, 0)?;
        let mut out = [0u8; 2];
        reader.read_exact(&mut out)?;
        root.write("dir/file", b"")?;
        assert!(reader.read(&mut out).is_err());
        assert!(file.open(&root, 0).is_err());
        root.rename("dir", &root, "moved")?;
        symlink("moved", temp.path().join("dir"))?;
        assert!(file.open(&root, 0).is_err());
        Ok(())
    }
}
