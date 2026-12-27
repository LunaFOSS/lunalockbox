//! Plaintext tree export into a trusted local parent.

use std::fs::File;
use std::path::Path;

use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, MetadataExt};
use rustix::fs::{self, Mode, OFlags};
use rustix::io::Errno;

use crate::catalog::folder_prefix;
use crate::export::{check_destination, check_output_directory, staging_name};
use crate::store::local::{parent_and_name, sync_directory};
use crate::store::{HEAD, Store};
use crate::{Error, Result, Vault};

impl<S: Store> Vault<S> {
    /// Export all files below a folder into a new private directory, stripping
    /// the folder prefix. Use an empty prefix for the entire snapshot.
    ///
    /// The destination parent must already exist and be trusted. Publication
    /// requires atomic no-replace directory rename. A crash or failed cleanup
    /// can leave a private plaintext .export-* directory in this parent.
    pub fn extract_tree(&self, prefix: &str, destination: impl AsRef<Path>) -> Result<usize> {
        if !cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple"
        )) {
            return Err(Error::Unsupported);
        }
        let folder = folder_prefix(prefix)?;
        // Sorted paths put every descendant of this exact folder in one range.
        let files = self.files()?;
        let first = files.partition_point(|entry| entry.path() < folder.as_str());
        let rest = &files[first..];
        let count = rest.partition_point(|entry| entry.path().starts_with(folder.as_str()));
        let selected = &rest[..count];
        if !prefix.is_empty() && selected.is_empty() {
            return Err(Error::NotFound);
        }
        if selected.iter().any(|entry| {
            entry
                .path()
                .split('/')
                .any(|part| part.eq_ignore_ascii_case(HEAD))
        }) {
            return Err(Error::InvalidInput);
        }
        let (parent, name) = parent_and_name(destination.as_ref())?;
        if name.as_os_str().eq_ignore_ascii_case(HEAD) {
            return Err(Error::InvalidInput);
        }
        check_destination(&parent, name)?;

        let mut stage = Stage::new(&parent, name)?;
        for entry in selected {
            let path = &entry.path()[folder.len()..];
            stage.write(path, |file| self.stream(entry, file))?;
        }
        stage.publish(name)
    }
}

fn creation_error(error: Errno) -> Error {
    match error {
        Errno::EXIST => Error::Conflict,
        _ => Error::Unavailable,
    }
}

fn private_dir(parent: &Dir, name: &str) -> Result<Dir> {
    let dir = parent.open_dir_nofollow(name)?;
    if fs::fstat(&dir).map_err(std::io::Error::from)?.st_mode & 0o777 != 0o700 {
        return Err(Error::Unsupported);
    }
    check_output_directory(&dir)?;
    Ok(dir)
}

struct Stage<'a> {
    parent: &'a Dir,
    temp: String,
    root: Dir,
    // Borrow the authenticated paths. A trailing slash records the deepest
    // directory created if staging failed before the file could be opened.
    created: Vec<&'a str>,
    published: bool,
}

impl<'a> Stage<'a> {
    fn new(parent: &'a Dir, destination: &Path) -> Result<Self> {
        let temp = staging_name()?;
        if destination.as_os_str().eq_ignore_ascii_case(&temp) {
            return Err(Error::Conflict);
        }
        fs::mkdirat(parent, &temp, Mode::RWXU).map_err(creation_error)?;
        let root = private_dir(parent, &temp).inspect_err(|_| {
            let _ = parent.remove_dir(&temp);
        })?;
        Ok(Self {
            parent,
            temp,
            root,
            created: Vec::new(),
            published: false,
        })
    }

    fn write(&mut self, path: &'a str, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
        let previous = self.created.last().copied().unwrap_or("");
        self.created.push("");
        let progress = self.created.last_mut().unwrap();
        let mut dir = self.root.try_clone()?;
        let mut start = 0;
        for (i, _) in path.match_indices('/') {
            let part = &path[start..i];
            start = i + 1;
            // Sorted paths make every exact directory prefix contiguous.
            // Exclusive creation catches case and normalization collisions.
            if !previous.starts_with(&path[..start]) {
                fs::mkdirat(&dir, part, Mode::RWXU).map_err(creation_error)?;
                *progress = &path[..start];
                sync_directory(&dir).map_err(|_| Error::Unavailable)?;
            }
            dir = private_dir(&dir, part)?;
        }
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let fd = fs::openat(&dir, &path[start..], flags, Mode::RUSR | Mode::WUSR)
            .map_err(creation_error)?;
        *progress = path;
        if fs::fstat(&fd).map_err(std::io::Error::from)?.st_mode & 0o777 != 0o600 {
            return Err(Error::Unsupported);
        }
        let mut file = File::from(fd);
        write(&mut file)?;
        file.sync_all()?;
        sync_directory(&dir).map_err(|_| Error::Unavailable)
    }

    fn anchored(&self) -> std::io::Result<bool> {
        let expected = self.root.dir_metadata()?;
        let actual = self.parent.symlink_metadata(&self.temp)?;
        Ok(actual.is_dir() && expected.dev() == actual.dev() && expected.ino() == actual.ino())
    }

    fn publish(mut self, name: &Path) -> Result<usize> {
        sync_directory(&self.root).map_err(|_| Error::Unavailable)?;
        check_output_directory(self.parent)?;
        if !self.anchored()? {
            return Err(Error::Conflict);
        }
        rename_new(self.parent, &self.temp, name)?;
        self.published = true;
        sync_directory(self.parent)?;
        Ok(self.created.len())
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_new(parent: &Dir, temp: &str, name: &Path) -> Result<()> {
    match fs::renameat_with(parent, temp, parent, name, fs::RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => Err(Error::Unsupported),
        Err(Errno::EXIST | Errno::NOTEMPTY) => Err(Error::Conflict),
        Err(_) => Err(Error::CommitUncertain),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn rename_new(_: &Dir, _: &str, _: &Path) -> Result<()> {
    Err(Error::Unsupported)
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if self.published || !matches!(self.anchored(), Ok(true)) {
            return;
        }
        for &path in self.created.iter().rev() {
            let _ = remove_branch(&self.root, path);
        }
        if self.parent.remove_dir(&self.temp).is_ok() {
            let _ = sync_directory(self.parent);
        }
    }
}

// Remove only our own leaves and empty ancestors. Reopen from the anchored
// root in bounded batches so even a deep catalog needs few descriptors.
fn remove_branch(root: &Dir, path: &str) -> std::io::Result<()> {
    let (folders, file) = path.rsplit_once('/').unwrap_or(("", path));
    let mut leaf = (!file.is_empty()).then_some(file);
    let mut parts: Vec<_> = folders.split_terminator('/').collect();
    loop {
        let start = parts.len().saturating_sub(16);
        let mut parents = Vec::new();
        let mut dir = root.try_clone()?;
        for (i, &part) in parts.iter().enumerate() {
            let child = dir.open_dir_nofollow(part)?;
            if i >= start {
                parents.push((dir, part));
            }
            dir = child;
        }
        if let Some(file) = leaf.take() {
            dir.remove_file(file)?;
        }
        for (parent, part) in parents.into_iter().rev() {
            parent.remove_dir(part)?;
        }
        if start == 0 {
            return Ok(());
        }
        parts.truncate(start);
    }
}
