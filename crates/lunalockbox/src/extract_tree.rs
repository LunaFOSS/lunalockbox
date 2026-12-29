//! Plaintext tree export into a trusted local parent.

use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, MetadataExt};
use rustix::fs::{self, Mode, OFlags};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::catalog::{folder_prefix, in_folder};
use crate::export::{check_destination, check_no_marker, check_output_directory, staging_name};
use crate::store::local::{parent_and_name, sync_directory};
use crate::store::{HEAD, Store};
use crate::{Error, Result, Vault};

impl<S: Store> Vault<S> {
    /// Export all files below a folder into a new private directory, stripping
    /// the folder prefix. Use an empty prefix for the entire snapshot.
    ///
    /// Check all selected names on the destination filesystem before reading
    /// file contents. A collision or change in spelling cancels the export.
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
        let selected = in_folder(self.files()?, &folder);
        if !prefix.is_empty() && selected.is_empty() {
            return Err(Error::NotFound);
        }
        let (parent, name) = parent_and_name(destination.as_ref())?;
        if name.as_os_str().eq_ignore_ascii_case(HEAD) {
            return Err(Error::InvalidInput);
        }
        check_destination(&parent, name)?;

        let mut stage = Stage::new(&parent, name, selected.len())?;
        for entry in selected {
            stage.reserve(&entry.path()[folder.len()..])?;
        }
        stage.check_names()?;
        for (entry, slot) in selected.iter().zip(&stage.created) {
            stage.write(slot, |file| {
                self.stream(entry, &mut *file)?;
                entry.restore_modified(file)
            })?;
        }
        stage.publish(name)
    }
}

fn creation_error(error: Errno) -> Error {
    match error {
        Errno::EXIST => Error::Conflict,
        Errno::NAMETOOLONG | Errno::INVAL => Error::Unsupported,
        _ => Error::Unavailable,
    }
}

fn private_dir(parent: &Dir, name: &str) -> Result<Dir> {
    let dir = parent.open_dir_nofollow(name)?;
    if fs::fstat(&dir).map_err(std::io::Error::from)?.st_mode & 0o777 != 0o700 {
        return Err(Error::Unsupported);
    }
    // The parent chain is checked once before staging and again at publication.
    check_no_marker(&dir)?;
    Ok(dir)
}

#[derive(PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    changed: (i64, i64),
}

impl Identity {
    fn placeholder(file: &File) -> Result<Self> {
        let m = file.metadata()?;
        if !m.is_file() || m.len() != 0 || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }

    fn matches(&self, m: &cap_std::fs::Metadata) -> bool {
        m.is_file() && m.dev() == self.device && m.ino() == self.inode
    }
}

struct Slot<'a> {
    path: &'a str,
    identity: Option<Identity>,
}

struct Stage<'a> {
    parent: &'a Dir,
    temp: String,
    root: Dir,
    // Borrow the authenticated paths. A trailing slash records the deepest
    // directory created if staging failed before the file could be opened.
    created: Vec<Slot<'a>>,
    published: bool,
}

impl<'a> Stage<'a> {
    fn new(parent: &'a Dir, destination: &Path, count: usize) -> Result<Self> {
        let mut created = Vec::new();
        created
            .try_reserve_exact(count)
            .map_err(|_| Error::TooLarge)?;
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
            created,
            published: false,
        })
    }

    fn reserve(&mut self, path: &'a str) -> Result<()> {
        let previous = self.created.last().map_or("", |slot| slot.path);
        self.created.push(Slot {
            path: "",
            identity: None,
        });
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
                progress.path = &path[..start];
                sync_directory(&dir).map_err(|_| Error::Unavailable)?;
            }
            dir = private_dir(&dir, part)?;
        }
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let fd = fs::openat(&dir, &path[start..], flags, Mode::RUSR | Mode::WUSR)
            .map_err(creation_error)?;
        progress.path = path;
        progress.identity = Some(Identity::placeholder(&File::from(fd))?);
        Ok(())
    }

    fn directory(&self, prefix: &str) -> Result<Dir> {
        let mut dir = self.root.try_clone()?;
        for part in prefix.split_terminator('/') {
            dir = private_dir(&dir, part)?;
        }
        Ok(dir)
    }

    // Exclusive creation detects collisions. Also reject a single name silently
    // rewritten by the filesystem, even when the old spelling still resolves.
    fn check_names(&self) -> Result<()> {
        let mut pending = Vec::new();
        let mut next = Some(("", self.root.try_clone()?));
        let mut files = 0;
        let mut path = Zeroizing::new(String::with_capacity(crate::MAX_PATH));
        loop {
            let (prefix, dir) = if let Some(child) = next.take() {
                child
            } else if let Some(prefix) = pending.pop() {
                (prefix, self.directory(prefix)?)
            } else {
                break;
            };
            for item in dir.entries()? {
                let item = item?;
                let name = item.file_name();
                let kind = item.file_type()?;
                path.clear();
                path.push_str(prefix);
                let name = name.to_str().ok_or(Error::Unsupported)?;
                path.push_str(name);
                if kind.is_dir() {
                    path.push('/');
                }
                let index = self
                    .created
                    .partition_point(|slot| slot.path < path.as_str());
                let slot = self.created.get(index).ok_or(Error::Unsupported)?;
                if kind.is_dir() && slot.path.starts_with(path.as_str()) {
                    // Descend directly for long chains without keeping a
                    // descriptor per level. Reopen siblings from the root.
                    let child = &slot.path[..path.len()];
                    if next.is_none() {
                        next = Some((child, private_dir(&dir, name)?));
                    } else {
                        pending.push(child);
                    }
                } else if kind.is_file() && slot.path == path.as_str() {
                    files += 1;
                } else {
                    return Err(Error::Unsupported);
                }
            }
        }
        if files != self.created.len() {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn write(&self, slot: &Slot<'_>, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
        let (folders, name) = slot.path.rsplit_once('/').unwrap_or(("", slot.path));
        let dir = self.directory(folders)?;
        let expected = slot.identity.as_ref().ok_or(Error::Conflict)?;
        if !expected.matches(&dir.symlink_metadata(name)?) {
            return Err(Error::Conflict);
        }
        // Never truncate on open. Reject any replacement or newly linked
        // placeholder before writing through the checked descriptor.
        let flags =
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        let fd = fs::openat(&dir, name, flags, Mode::empty()).map_err(creation_error)?;
        let mut file = File::from(fd);
        if Identity::placeholder(&file)? != *expected {
            return Err(Error::Conflict);
        }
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
        for slot in self.created.iter().rev() {
            let _ = remove_branch(&self.root, slot);
        }
        if self.parent.remove_dir(&self.temp).is_ok() {
            let _ = sync_directory(self.parent);
        }
    }
}

// Remove only our own leaves and empty ancestors. Reopen from the anchored
// root in bounded batches so even a deep catalog needs few descriptors.
fn remove_branch(root: &Dir, slot: &Slot<'_>) -> std::io::Result<()> {
    let path = slot.path;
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
            if let Some(identity) = &slot.identity
                && !identity.matches(&dir.symlink_metadata(file)?)
            {
                return Ok(());
            }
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

#[test]
fn preflight_rejects_rewritten_names() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let parent = Dir::open_ambient_dir(temp.path(), cap_std::ambient_authority())?;
    let mut stage = Stage::new(&parent, Path::new("out"), 1)?;
    stage.reserve("folder/exact")?;
    stage
        .root
        .rename("folder/exact", &stage.root, "folder/changed")?;
    assert!(matches!(stage.check_names(), Err(Error::Unsupported)));
    stage
        .root
        .rename("folder/changed", &stage.root, "folder/exact")?;
    drop(stage);
    assert_eq!(parent.entries()?.count(), 0);
    Ok(())
}
