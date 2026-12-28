//! Scan one trusted, stable source tree before opening file contents.
use std::collections::HashMap;
use std::io::{self, Read};
use std::path::Path;

use cap_std::fs::{Dir, File, Metadata, MetadataExt};
use rustix::fs::{self, Mode, OFlags};
use zeroize::Zeroizing;

use crate::{
    Error, Import, MAX_PATH_BYTES, Result, Vault,
    catalog::{MAX_ENTRIES, folder_prefix},
    store::{HEAD, Store},
    validate_path,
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

fn scan(root: &Dir, prefix: &str, limit: usize) -> Result<Vec<Source>> {
    let mut files = Vec::new();
    let mut pending = vec![Zeroizing::new(String::new())];
    let mut bytes = 0;
    while let Some(relative) = pending.pop() {
        bytes -= relative.len();
        let dir = directory(root.try_clone()?, Path::new(relative.as_str()))?;
        for item in dir.entries()? {
            let name = item?.file_name();
            let name = name.to_str().ok_or(Error::InvalidInput)?;
            if name.eq_ignore_ascii_case(HEAD) {
                return Err(Error::InvalidInput);
            }
            let path = Zeroizing::new([prefix, relative.as_str(), name].concat());
            validate_path(&path)?;
            let metadata = dir.symlink_metadata(name)?;
            if metadata.is_dir() {
                let child = Zeroizing::new([&path[prefix.len()..], "/"].concat());
                bytes += child.len();
                pending.push(child);
            } else if metadata.is_file() {
                if files.len() == limit {
                    return Err(Error::TooLarge);
                }
                bytes += path.len();
                files.push(Source { path, metadata });
            } else {
                return Err(Error::InvalidInput);
            }
            if bytes > MAX_PATH_BYTES || pending.len() > MAX_ENTRIES {
                return Err(Error::TooLarge);
            }
        }
    }
    Ok(files)
}

impl<S: Store> Vault<S> {
    fn scan_tree(&self, source: &Path, prefix: &str) -> Result<(Dir, usize, Vec<Source>)> {
        let limit = MAX_ENTRIES - self.writable_files()?.len();
        if source.as_os_str().is_empty()
            || prefix
                .split('/')
                .any(|name| name.eq_ignore_ascii_case(HEAD))
        {
            return Err(Error::InvalidInput);
        }
        let base = folder_prefix(prefix)?;
        let cwd = Dir::open_ambient_dir(".", cap_std::ambient_authority())?;
        let root = directory(cwd, source)?;
        let files = scan(&root, &base, limit)?;
        Ok((root, base.len(), files))
    }

    /// Import the contents of a stable local directory under a vault folder
    /// (empty for the root), in one snapshot. Symlinks, special files and
    /// nested vaults are rejected. Empty directories have no catalog entry.
    pub fn import_tree(
        &mut self,
        source: impl AsRef<Path>,
        prefix: &str,
        tags: &[&str],
    ) -> Result<usize> {
        let (root, skip, files) = self.scan_tree(source.as_ref(), prefix)?;
        self.add_many(files.iter().map(|file| Import {
            path: &file.path,
            size: file.metadata.len(),
            tags,
            open: || file.open(&root, skip),
        }))?;
        Ok(files.len())
    }

    /// Like [Self::import_tree], with one (source-relative path, tags) row per
    /// file, in any order. All rows must match exactly before any file is read.
    /// Pass exact tag strings, without query quoting. The vault's format
    /// determines which labels are valid. Use an empty tag list for an
    /// untagged file. Missing rows return
    /// [Error::NotFound]. Unknown and duplicate paths return [Error::InvalidInput].
    pub fn import_tree_tagged(
        &mut self,
        source: impl AsRef<Path>,
        prefix: &str,
        rows: impl IntoIterator<Item = Result<(String, Vec<String>)>>,
    ) -> Result<usize> {
        let (root, skip, files) = self.scan_tree(source.as_ref(), prefix)?;
        let root = &root;
        self.import_batch(|add| {
            // Only the trusted scan supplies paths to open. Removing a match
            // also rejects repeated rows without retaining any manifest text.
            let mut pending: HashMap<_, _> = files
                .iter()
                .map(|file| (&file.path[skip..], file))
                .collect();
            for row in rows {
                let row = Zeroizing::new(row?);
                let file = pending.remove(row.0.as_str()).ok_or(Error::InvalidInput)?;
                let tags: Vec<_> = row.1.iter().map(String::as_str).collect();
                add(Import {
                    path: &file.path,
                    size: file.metadata.len(),
                    tags: &tags,
                    open: move || file.open(root, skip),
                })?;
            }
            if !pending.is_empty() {
                return Err(Error::NotFound);
            }
            Ok(())
        })?;
        Ok(files.len())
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
        let files = scan(&root, "", 1)?;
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
