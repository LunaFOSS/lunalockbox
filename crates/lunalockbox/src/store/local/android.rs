//! Some Android shared-storage mounts lack flock, hard links and RENAME_NOREPLACE.
use std::fs::{File, TryLockError};
use std::io::Write;

use rustix::fs::{self, AtFlags, OFlags};
use rustix::io::Errno;

use super::{HEAD, Local, PendingFile, lock_error, sync_directory};
use crate::{Error, Result};

#[cfg(target_os = "android")]
pub(super) fn is_fuse(file: &File) -> Result<bool> {
    let info = fs::fstatfs(file).map_err(|_| Error::Unavailable)?;
    Ok(info.f_type as u32 == 0x6573_5546) // FUSE_SUPER_MAGIC
}

pub(super) fn after_lock(
    file: &File,
    shared: bool,
    result: std::result::Result<(), TryLockError>,
    fuse: impl FnOnce() -> Result<bool>,
) -> Result<()> {
    // These protocols can be independent. Never switch after contention or an I/O error.
    match result {
        Err(TryLockError::Error(e))
            if e.raw_os_error() == Some(Errno::NOSYS.raw_os_error()) && fuse()? =>
        {
            ofd_lock(file, shared)
        }
        result => result.map_err(lock_error),
    }
}

// Bionic requires flock64 for OFD commands. nix takes flock, smaller on 32-bit Android.
#[cfg(target_pointer_width = "32")]
fn ofd_lock(_: &File, _: bool) -> Result<()> {
    Err(Error::Unsupported)
}

#[cfg(target_pointer_width = "64")]
fn ofd_lock(file: &File, shared: bool) -> Result<()> {
    use nix::{
        errno::Errno,
        fcntl::{FcntlArg, fcntl},
        libc,
    };

    let range = libc::flock {
        l_type: if shared { libc::F_RDLCK } else { libc::F_WRLCK } as _,
        l_whence: libc::SEEK_SET as _,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    };
    loop {
        match fcntl(file, FcntlArg::F_OFD_SETLK(&range)) {
            Ok(_) => return Ok(()),
            Err(Errno::EINTR) => continue,
            Err(Errno::EAGAIN | Errno::EACCES) => return Err(Error::Conflict),
            Err(_) => return Err(Error::Unavailable),
        }
    }
}

impl Local {
    pub(super) fn finish_shared_create(
        &self,
        pending: PendingFile<'_>,
        name: &str,
        bytes: &[u8],
        rename: rustix::io::Result<()>,
    ) -> Result<()> {
        match rename {
            Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {}
            result => return pending.finish(result.map_err(Into::into)),
        }
        #[cfg(target_os = "android")]
        self.direct_objects
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let temp = pending.temp.ok_or(Error::Unavailable)?;
        if name != HEAD {
            pending.finish(self.dir.remove_file(temp))?;
            return self.create_object(name, bytes);
        }

        // publish holds .publish.lock through directory sync. Only cooperating
        // writers may change the head, and all must take this same lock.
        match fs::statat(&self.dir, HEAD, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(Error::Conflict),
            Err(Errno::NOENT) => {}
            Err(_) => return Err(Error::Unavailable),
        }
        pending.finish(self.dir.rename(temp, &self.dir, HEAD))
    }

    // Only immutable ciphertext may be created directly. No committed head
    // can reference it until the complete object is durable.
    pub(super) fn create_object(&self, name: &str, bytes: &[u8]) -> Result<()> {
        if name == HEAD {
            return Err(Error::InvalidInput);
        }
        let (mut file, _) = self.regular(name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let written = fs::fstat(&file).map_err(|_| Error::Unavailable)?;
        let visible = fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| Error::Unavailable)?;
        if written.st_dev != visible.st_dev
            || written.st_ino != visible.st_ino
            || usize::try_from(visible.st_size) != Ok(bytes.len())
        {
            return Err(Error::Conflict);
        }
        sync_directory(&self.dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use std::os::unix::fs::symlink;
    use std::sync::Barrier;
    use tempfile::tempdir;

    const OBJECT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn only_enosys_on_confirmed_fuse_allows_fallback() -> Result<()> {
        let file = tempfile::tempfile()?;
        let failed = |e: Errno| Err(TryLockError::Error(e.into()));
        after_lock(&file, false, Ok(()), || panic!())?;
        assert!(matches!(
            after_lock(&file, false, Err(TryLockError::WouldBlock), || panic!()),
            Err(Error::Conflict)
        ));
        for e in [Errno::ACCESS, Errno::IO, Errno::OPNOTSUPP] {
            assert!(after_lock(&file, false, failed(e), || panic!()).is_err());
        }
        assert!(after_lock(&file, false, failed(Errno::NOSYS), || Ok(false)).is_err());
        assert!(
            after_lock(&file, false, failed(Errno::NOSYS), || Err(
                Error::Unavailable
            ))
            .is_err()
        );
        Ok(())
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn ofd_allows_readers_and_excludes_other_publishers_until_last_close() -> Result<()> {
        let fallback = |file: &File, shared| {
            after_lock(
                file,
                shared,
                Err(TryLockError::Error(Errno::NOSYS.into())),
                || Ok(true),
            )
        };
        let dir = tempdir()?;
        let reader = File::open(dir.path())?;
        fallback(&reader, true)?;
        fallback(&File::open(dir.path())?, true)?;
        assert!(fallback(&reader, false).is_err());

        let owner = tempfile::NamedTempFile::new_in(dir.path())?;
        let contender = owner.reopen()?;
        fallback(owner.as_file(), false)?;
        let duplicate = owner.as_file().try_clone()?;
        drop(owner);
        for shared in [true, false] {
            assert!(matches!(fallback(&contender, shared), Err(Error::Conflict)));
        }
        drop(duplicate);
        fallback(&contender, false)
    }

    // Simulate an Android FUSE no-replace error after durable staging.
    fn create(store: &Local, name: &str, bytes: &[u8], error: Errno) -> Result<()> {
        let _lock = (name == HEAD)
            .then(|| store.publication_lock(OFlags::RDWR | OFlags::CREATE))
            .transpose()?;
        let temp = format!(".tmp-{}", hex::encode(crate::crypto::random::<16>()?));
        let (mut file, _) = store.regular(&temp, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        let pending = PendingFile::new(&store.dir, &temp);
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        store.finish_shared_create(pending, name, bytes, Err(error))
    }

    #[test]
    fn neither_initial_head_nor_immutable_object_can_clobber_a_competing_create() -> Result<()> {
        let dir = tempdir()?;
        let first = Local::open(dir.path())?;
        let second = Local::open(dir.path())?;
        for name in [OBJECT, HEAD] {
            let barrier = Barrier::new(2);
            let start = |store: &Local, bytes: &[u8]| {
                barrier.wait();
                create(store, name, bytes, Errno::OPNOTSUPP)
            };
            let (a, b) = std::thread::scope(|scope| {
                let a = scope.spawn(|| start(&first, b"one"));
                let b = start(&second, b"two");
                (a.join().unwrap(), b)
            });
            let expected = match (a, b) {
                (Ok(()), Err(Error::Conflict)) => b"one",
                (Err(Error::Conflict), Ok(())) => b"two",
                _ => panic!("expected exactly one successful creation"),
            };
            assert!(matches!(
                create(&first, name, b"again", Errno::NOSYS),
                Err(Error::Conflict)
            ));
            assert_eq!(first.read(name, 3)?, expected);
        }
        let (_, previous) = first.head(3)?;
        second.publish(Some(&previous), b"new")?;
        assert!(matches!(
            first.publish(Some(&previous), b"stale"),
            Err(Error::Conflict)
        ));
        assert_eq!(first.head(3)?.0, b"new");
        Ok(())
    }

    #[test]
    fn no_retry_after_uncertain_rename_and_no_replacing_symlinks() -> Result<()> {
        let dir = tempdir()?;
        let store = Local::open(dir.path())?;
        assert!(matches!(
            store.create_object(HEAD, b"partial"),
            Err(Error::InvalidInput)
        ));
        for name in [OBJECT, HEAD] {
            let path = dir.path().join(name);
            assert!(matches!(
                create(&store, name, b"data", Errno::IO),
                Err(Error::CommitUncertain)
            ));
            assert!(!path.try_exists()?);
            symlink("missing", &path)?;
            assert!(matches!(
                create(&store, name, b"data", Errno::INVAL),
                Err(Error::Conflict)
            ));
            assert!(path.is_symlink());
        }
        assert!(!dir.path().join("missing").try_exists()?);
        assert!(!dir.path().read_dir()?.any(|entry| {
            entry
                .unwrap()
                .file_name()
                .as_encoded_bytes()
                .starts_with(b".tmp-")
        }));
        Ok(())
    }
}
