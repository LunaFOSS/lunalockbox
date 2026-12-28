//! Directory storage for Unix. Callers must trust the chosen parent and restrict
//! the vault directory to cooperating writers. Anyone able to replace lock or
//! staging entries can interfere with publication. A network mount must provide
//! coherent locking, atomic publication and durable sync across clients.

use std::fs::{File, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Mutex;

use cap_fs_ext::DirExt;
use cap_std::ambient_authority;
use cap_std::fs::{Dir, DirBuilder, DirBuilderExt};
use rustix::fs::{self, Mode, OFlags};
use sha2::{Digest, Sha256};

use super::{HEAD, HEAD_LIMIT, Revision, Store, check_name};
use crate::{Error, Result};

#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
mod android;
mod maintenance;
pub(crate) use maintenance::Candidate;

const LOCK: &str = ".publish.lock";

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_smb(dir: &Dir) -> Result<bool> {
    // SMB_SUPER_MAGIC, CIFS_SUPER_MAGIC and SMB2_SUPER_MAGIC from linux/magic.h.
    let fs = fs::fstatfs(dir).map_err(|_| Error::Unavailable)?;
    Ok(matches!(
        fs.f_type as u32,
        0x517b | 0xff53_4d42 | 0xfe53_4d42
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn is_smb(_dir: &Dir) -> Result<bool> {
    Ok(false)
}

/// An open vault directory. All accesses stay relative to this handle, even if
/// a parent directory is later moved or replaced. Recognized Linux and Android
/// SMB mounts are read-only, even if the account permits writes.
pub struct Local {
    dir: Dir,
    smb: bool,
    #[cfg(target_os = "android")]
    direct_objects: std::sync::atomic::AtomicBool,
    // Only an exclusive session may hold the publication lock persistently.
    maintenance: Option<Mutex<Option<File>>>,
    // Release this independent directory lock last, after the publication lock.
    session_lock: File,
}

fn lock_error(error: TryLockError) -> Error {
    match error {
        TryLockError::WouldBlock => Error::Conflict,
        TryLockError::Error(_) => Error::Unavailable,
    }
}

fn lock(file: &File, shared: bool) -> Result<()> {
    let result = if shared {
        file.try_lock_shared()
    } else {
        file.try_lock()
    };
    #[cfg(target_os = "android")]
    return android::after_lock(file, shared, result, || android::is_fuse(file));
    #[cfg(not(target_os = "android"))]
    result.map_err(lock_error)
}

impl Local {
    /// Exclusively create an empty directory under an existing trusted parent.
    /// An error after creation can leave the directory in place.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let (parent, name) = parent_and_name(path.as_ref())?;
        if is_smb(&parent)? {
            return Err(Error::ReadOnly);
        }
        parent
            .create_dir_with(name, DirBuilder::new().mode(0o700))
            .map_err(|error| match error.kind() {
                ErrorKind::AlreadyExists => Error::Conflict,
                _ => Error::Unavailable,
            })?;
        sync_directory(&parent)?;
        let dir = parent.open_dir_nofollow(name)?;
        Self::locked(dir, false)
    }

    /// Open an existing directory without following a final symlink or
    /// modifying the vault. The caller authenticates the contents.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::locked(Self::open_dir(path.as_ref())?, false)
    }

    fn open_dir(path: &Path) -> Result<Dir> {
        if path == Path::new(".") {
            return Ok(Dir::open_ambient_dir(".", ambient_authority())?);
        }
        let (parent, name) = parent_and_name(path)?;
        let dir = parent.open_dir_nofollow(name);
        // Linux CIFS can cache absence for a second even with actimeo=0.
        // Recheck only this final component, relative to the same trusted parent.
        if dir.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotFound) && is_smb(&parent)? {
            std::thread::sleep(std::time::Duration::from_millis(1100));
            return Ok(parent.open_dir_nofollow(name)?);
        }
        Ok(dir?)
    }

    fn locked(dir: Dir, exclusive: bool) -> Result<Self> {
        // Check the opened directory, including when the vault is a mount point.
        // Independent SMB mounts can grant incompatible maintenance locks.
        let smb = is_smb(&dir)?;
        if smb && exclusive {
            return Err(Error::Unsupported);
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = fs::openat(&dir, ".", flags, Mode::empty()).map_err(|_| Error::Unavailable)?;
        let session_lock = File::from(fd);
        if exclusive {
            // An exclusive OFD lock requires write access, impossible on directories.
            session_lock.try_lock().map_err(lock_error)?;
        } else {
            lock(&session_lock, true)?;
        }
        Ok(Self {
            dir,
            smb,
            #[cfg(target_os = "android")]
            direct_objects: std::sync::atomic::AtomicBool::new(false),
            session_lock,
            maintenance: exclusive.then(|| Mutex::new(None)),
        })
    }

    fn require_normal_session(&self) -> Result<()> {
        if self.smb || self.maintenance.is_some() {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    fn publication_lock(&self, flags: OFlags) -> Result<File> {
        let (file, _) = self.regular(LOCK, flags)?;
        lock(&file, false)?;
        Ok(file)
    }

    pub(crate) fn check_revision(&self, expected: &Revision) -> Result<()> {
        let (_, current) = self.head(HEAD_LIMIT)?;
        if current != *expected {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn regular(&self, name: &str, flags: OFlags) -> Result<(File, u64)> {
        // A FIFO can otherwise block before we get to check the opened handle.
        let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        let fd =
            fs::openat(&self.dir, name, flags, Mode::RUSR | Mode::WUSR).map_err(|e| match e {
                rustix::io::Errno::EXIST if flags.contains(OFlags::EXCL) => Error::Conflict,
                _ => Error::Unavailable,
            })?;
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(Error::Corrupt);
        }
        Ok((file, metadata.len()))
    }

    fn install(&self, name: &str, bytes: &[u8], replace: bool) -> Result<()> {
        #[cfg(target_os = "android")]
        if name != HEAD
            && self
                .direct_objects
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return self.create_object(name, bytes);
        }
        let nonce = crate::crypto::random::<16>()?;
        let temp = format!(".tmp-{}", hex::encode(nonce));
        let (mut file, _) = self.regular(&temp, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        let pending = PendingFile::new(&self.dir, &temp);
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        written?;

        if replace {
            return pending.finish(self.dir.rename(&temp, &self.dir, name));
        }
        #[cfg(target_os = "android")]
        if android::is_fuse(&self.session_lock)? {
            let result = fs::renameat_with(
                &self.dir,
                &temp,
                &self.dir,
                name,
                fs::RenameFlags::NOREPLACE,
            );
            return self.finish_shared_create(pending, name, bytes, result);
        }
        pending.finish(install_new(&self.dir, &temp, Path::new(name)))
    }
}

// Arm only after exclusive creation. Never remove a staging name after a
// successful publication, even if the final directory sync fails.
pub(crate) struct PendingFile<'a> {
    dir: &'a Dir,
    temp: Option<&'a str>,
}

impl<'a> PendingFile<'a> {
    pub(crate) fn new(dir: &'a Dir, temp: &'a str) -> Self {
        Self {
            dir,
            temp: Some(temp),
        }
    }

    pub(crate) fn finish(mut self, published: std::io::Result<()>) -> Result<()> {
        published.map_err(publication_error)?;
        self.temp = None;
        sync_directory(self.dir)
    }
}

impl Drop for PendingFile<'_> {
    fn drop(&mut self) {
        if let Some(temp) = self.temp
            && self.dir.remove_file(temp).is_ok()
        {
            // Best effort during failure or unwinding. Keep the original error.
            let _ = sync_directory(self.dir);
        }
    }
}

pub(crate) fn publication_error(error: std::io::Error) -> Error {
    match error.kind() {
        ErrorKind::AlreadyExists => Error::Conflict,
        ErrorKind::Unsupported => Error::Unsupported,
        _ => Error::CommitUncertain,
    }
}

pub(crate) fn install_new(dir: &Dir, temp: &str, name: &Path) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::io::Errno;
        match fs::renameat_with(dir, temp, dir, name, fs::RenameFlags::NOREPLACE) {
            // Some kernels or filesystems do not implement this flag.
            Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {}
            result => return result.map_err(Into::into),
        }
    }

    // Hard links also expose a complete inode and atomically refuse replacement.
    dir.hard_link(temp, dir, name)?;
    // Once visible, even a cleanup failure leaves durability uncertain.
    dir.remove_file(temp).map_err(std::io::Error::other)
}

impl Store for Local {
    fn parallel_reader(&self) -> Option<&(dyn Store + Sync)> {
        Some(self)
    }

    fn prepare_create(&self) -> Result<()> {
        self.require_normal_session()?;
        if self.dir.entries()?.next().transpose()?.is_some() {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn prepare_update(&self) -> Result<()> {
        self.require_normal_session()
    }

    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        check_name(name)?;
        let limit = if name == HEAD {
            limit.min(HEAD_LIMIT)
        } else {
            limit
        };
        let (file, expected) = self.regular(name, OFlags::RDONLY)?;
        if expected > limit as u64 {
            return Err(Error::TooLarge);
        }
        // Immutable objects and atomically replaced heads never change length
        // on an open handle. Reject a short read or an unexpected extension.
        let mut bytes = Vec::new();
        let capacity = (expected as usize).checked_add(1).ok_or(Error::TooLarge)?;
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| Error::TooLarge)?;
        file.take(capacity as u64).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != expected {
            return Err(Error::Unavailable);
        }
        Ok(bytes)
    }

    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        let bytes = self.read(HEAD, limit)?;
        let revision = if self.smb {
            Revision::read_only()
        } else {
            Revision(Sha256::digest(&bytes).to_vec())
        };
        Ok((bytes, revision))
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.require_normal_session()?;
        check_name(name)?;
        if name == HEAD {
            return Err(Error::InvalidInput);
        }
        self.install(name, bytes, false)
    }

    fn publish(&self, expected: Option<&Revision>, bytes: &[u8]) -> Result<Revision> {
        self.require_normal_session()?;
        if bytes.len() > HEAD_LIMIT {
            return Err(Error::TooLarge);
        }
        // The head itself is replaced. A separate permanent lock file keeps
        // contenders on the same inode across a rename. Close releases the lock.
        let _lock = self.publication_lock(OFlags::RDWR | OFlags::CREATE)?;
        let next = Revision(Sha256::digest(bytes).to_vec());
        if let Some(previous) = expected {
            self.check_revision(previous)?;
            if next == *previous {
                return Err(Error::Conflict);
            }
        }
        self.install(HEAD, bytes, expected.is_some())?;
        Ok(next)
    }
}

pub(crate) fn parent_and_name(path: &Path) -> Result<(Dir, &Path)> {
    let name = path.file_name().ok_or(Error::InvalidInput)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = Dir::open_ambient_dir(parent, ambient_authority())?;
    Ok((dir, Path::new(name)))
}

pub(crate) fn sync_directory(dir: &Dir) -> Result<()> {
    // cap-std may hold an O_PATH handle that cannot itself be synchronized.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    fs::openat(dir, ".", flags, Mode::empty())
        .and_then(fs::fsync)
        .map_err(|_| Error::CommitUncertain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Barrier;
    use tempfile::tempdir;

    const OBJECT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn exclusive_creation_and_bounded_immutable_reads() {
        let parent = tempdir().unwrap();
        let path = parent.path().join("vault");
        let store = Local::create(&path).unwrap();
        assert!(matches!(Local::create(&path), Err(Error::Conflict)));
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        store.create(OBJECT, b"first").unwrap();
        assert!(matches!(
            store.create(OBJECT, b"second"),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            store.create(HEAD, b"fake"),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            store.create("../escape", b""),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(store.read(OBJECT, 4), Err(Error::TooLarge)));
        assert_eq!(store.read(OBJECT, 5).unwrap(), b"first");
        let metadata = path.join(OBJECT).metadata().unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn anchored_after_move_and_rejects_links_and_fifos() {
        let parent = tempdir().unwrap();
        let path = parent.path().join("vault");
        let moved = parent.path().join("moved");
        let store = Local::create(&path).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        store.publish(None, b"head").unwrap();
        assert!(!path.join(HEAD).exists());
        assert_eq!(std::fs::read(moved.join(HEAD)).unwrap(), b"head");

        let link = parent.path().join("link");
        symlink(&moved, &link).unwrap();
        assert!(Local::open(link).is_err());
        symlink(HEAD, moved.join(OBJECT)).unwrap();
        assert!(store.read(OBJECT, 12).is_err());
        assert!(store.create(OBJECT, b"other").is_err());
        assert_eq!(store.head(12).unwrap().0, b"head");
        let fifo = "a".repeat(64);
        fs::mkfifoat(&store.dir, fifo.as_str(), Mode::RUSR | Mode::WUSR).unwrap();
        assert!(store.read(&fifo, 12).is_err());
    }

    #[test]
    fn lock_and_invalid_head_prevent_replacement() {
        let dir = tempdir().unwrap();
        let store = Local::open(dir.path()).unwrap();
        let previous = store.publish(None, b"original").unwrap();
        let lock = File::open(dir.path().join(LOCK)).unwrap();
        lock.lock().unwrap();
        assert!(matches!(
            store.publish(Some(&previous), b"new"),
            Err(Error::Conflict)
        ));
        drop(lock);
        assert_eq!(store.head(HEAD_LIMIT).unwrap().0, b"original");
        // Identical bytes cannot produce a fresh revision. Preserve the inode.
        use std::os::unix::fs::MetadataExt;
        let head = File::open(dir.path().join(HEAD)).unwrap();
        assert!(matches!(
            store.publish(Some(&previous), b"original"),
            Err(Error::Conflict)
        ));
        assert_eq!(head.metadata().unwrap().nlink(), 1);
        assert!(matches!(store.publish(None, b"new"), Err(Error::Conflict)));
        let too_long = vec![0; HEAD_LIMIT + 1];
        assert!(matches!(
            store.publish(Some(&previous), &too_long),
            Err(Error::TooLarge)
        ));
        std::fs::write(dir.path().join(HEAD), &too_long).unwrap();
        assert!(matches!(store.read(HEAD, usize::MAX), Err(Error::TooLarge)));
        assert!(matches!(
            store.publish(Some(&previous), b"new"),
            Err(Error::TooLarge)
        ));
        assert_eq!(std::fs::read(dir.path().join(HEAD)).unwrap(), too_long);
    }

    #[test]
    fn lost_head_is_not_recreated_and_unrelated_staging_is_preserved() -> Result<()> {
        let dir = tempdir()?;
        let store = Local::open(dir.path())?;
        store.prepare_create()?;
        let head = vec![7; HEAD_LIMIT];
        let old = store.publish(None, &head)?;
        assert_eq!(store.read(HEAD, HEAD_LIMIT)?, head);
        assert!(matches!(store.head(HEAD_LIMIT - 1), Err(Error::TooLarge)));

        let staging = dir.path().join(".tmp-previous");
        std::fs::rename(dir.path().join(HEAD), &staging)?;
        assert!(matches!(store.prepare_create(), Err(Error::Conflict)));
        assert!(matches!(
            store.publish(Some(&old), b"change"),
            Err(Error::Unavailable)
        ));
        assert!(!dir.path().join(HEAD).exists());
        assert_eq!(std::fs::read(staging)?, head);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unavailable_directory_sync_after_rename_requires_inspection() -> Result<()> {
        let dir = tempdir()?;
        let store = Local::open(dir.path())?;
        let old = store.publish(None, b"old")?;
        // Owner write + search allows rename but denies opening the directory
        // for fsync. Privileged runners may still be able to open it.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o300))?;
        let can_read = std::fs::read_dir(dir.path()).is_ok();
        let result = store.publish(Some(&old), b"new");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        if can_read {
            result?;
        } else {
            assert!(matches!(result, Err(Error::CommitUncertain)));
        }
        let (bytes, revision) = Local::open(dir.path())?.head(HEAD_LIMIT)?;
        assert_eq!(bytes, b"new");
        assert!(revision != old);
        assert!(matches!(
            store.publish(Some(&old), b"retry"),
            Err(Error::Conflict)
        ));
        Ok(())
    }

    #[test]
    fn two_clients_cannot_both_replace_one_revision() {
        let dir = tempdir().unwrap();
        let first = Local::open(dir.path()).unwrap();
        let second = Local::open(dir.path()).unwrap();
        let previous = first.publish(None, b"initial").unwrap();
        assert!(second.head(HEAD_LIMIT).unwrap().1 == previous);
        let barrier = Barrier::new(2);
        let publish = |store: &Local, bytes: &[u8]| {
            barrier.wait();
            store.publish(Some(&previous), bytes)
        };
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| publish(&first, b"a"));
            let b = publish(&second, b"b");
            (a.join().unwrap(), b)
        });
        let (bytes, revision) = first.head(HEAD_LIMIT).unwrap();
        match (a, b) {
            (Ok(winner), Err(Error::Conflict)) => assert!(bytes == b"a" && revision == winner),
            (Err(Error::Conflict), Ok(winner)) => assert!(bytes == b"b" && revision == winner),
            _ => panic!("expected exactly one successful publisher"),
        }
        assert!(matches!(
            first.publish(Some(&previous), b"stale"),
            Err(Error::Conflict)
        ));
        assert_eq!(second.head(HEAD_LIMIT).unwrap().0, bytes);
    }
}
