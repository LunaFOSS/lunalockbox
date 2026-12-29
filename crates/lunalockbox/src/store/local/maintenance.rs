//! Exclusive, local-only object inventory and removal. The vault layer
//! authenticates the current metadata pages and file chunks.

use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::{MutexGuard, TryLockError};

use cap_std::fs::MetadataExt as _;
use rustix::fs::OFlags;
use sha2::{Digest, Sha256};

use super::{LOCK, Local, Revision, check_name};
use crate::{Error, Result};

#[derive(PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) id: [u8; 32],
    pub(crate) bytes: u64,
    device: u64,
    inode: u64,
    changed: (i64, i64),
    modified: (i64, i64),
}

impl Candidate {
    // At 88 bytes per candidate, one full partition occupies 704 MiB.
    pub(crate) const LIMIT: usize = 8_388_608;

    // Commit to every field in the sorted inventory, including live objects,
    // so a plan need only retain one digest per partition across confirmation.
    pub(crate) fn stamp(items: &[Self]) -> [u8; 32] {
        let mut hash = Sha256::new();
        for item in items {
            hash.update(item.id);
            hash.update(item.bytes.to_le_bytes());
            hash.update(item.device.to_le_bytes());
            hash.update(item.inode.to_le_bytes());
            hash.update(item.changed.0.to_le_bytes());
            hash.update(item.changed.1.to_le_bytes());
            hash.update(item.modified.0.to_le_bytes());
            hash.update(item.modified.1.to_le_bytes());
        }
        hash.finalize().into()
    }
}

impl Local {
    /// Open for exclusive maintenance without creating or modifying any files.
    /// Close all other sessions, including clients using other protocols.
    /// Linux and Android reject recognized SMB mounts. The lock is released on drop.
    pub fn open_for_maintenance(path: impl AsRef<Path>) -> Result<Self> {
        let dir = Self::open_dir(path.as_ref())?;
        let local = Self::locked(dir, true)?;
        drop(local.maintenance_lock()?);
        Ok(local)
    }

    // Serialize operations even when callers share one exclusive handle.
    fn maintenance_lock(&self) -> Result<MutexGuard<'_, Option<File>>> {
        let mut guard = self
            .maintenance
            .as_ref()
            .ok_or(Error::ReadOnly)?
            .try_lock()
            .map_err(|error| match error {
                TryLockError::WouldBlock => Error::Conflict,
                TryLockError::Poisoned(_) => Error::Unavailable,
            })?;
        if guard.is_none() {
            match self.dir.symlink_metadata(LOCK) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(guard),
                Err(_) => return Err(Error::Unavailable),
                Ok(m) if !m.is_file() || m.nlink() != 1 => return Err(Error::Corrupt),
                Ok(_) => *guard = Some(self.publication_lock(OFlags::RDONLY)?),
            }
        }
        if let Some(file) = guard.as_ref() {
            self.check_publisher(file)?;
        }
        Ok(guard)
    }

    fn check_publisher(&self, file: &File) -> Result<()> {
        let held = file.metadata()?;
        let current = self.dir.symlink_metadata(LOCK)?;
        if !current.is_file()
            || current.nlink() != 1
            || current.dev() != held.dev()
            || current.ino() != held.ino()
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn candidate(&self, name: &str, id: [u8; 32]) -> Result<Candidate> {
        let m = self
            .dir
            .symlink_metadata(name)
            .map_err(|e| match e.kind() {
                ErrorKind::NotFound => Error::Conflict,
                _ => Error::Unavailable,
            })?;
        if !m.is_file() || m.nlink() != 1 {
            return Err(Error::Corrupt);
        }
        Ok(Candidate {
            id,
            bytes: m.len(),
            device: m.dev(),
            inode: m.ino(),
            changed: (m.ctime(), m.ctime_nsec()),
            modified: (m.mtime(), m.mtime_nsec()),
        })
    }

    pub(crate) fn scan(
        &self,
        limit: usize,
        include: impl Fn(&[u8; 32]) -> bool,
    ) -> Result<Vec<Candidate>> {
        let _guard = self.maintenance_lock()?;
        let mut objects = Vec::new();
        for item in self.dir.entries()? {
            let file_name = item?.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.len() != 64 || check_name(name).is_err() {
                continue;
            }
            let mut id = [0; 32];
            hex::decode_to_slice(name, &mut id).map_err(|_| Error::Corrupt)?;
            if !include(&id) {
                continue;
            }
            if objects.len() >= limit {
                return Err(Error::TooLarge);
            }
            objects.try_reserve(1).map_err(|_| Error::TooLarge)?;
            objects.push(self.candidate(name, id)?);
        }
        objects.sort_unstable_by_key(|item| item.id);
        if objects.windows(2).any(|pair| pair[0].id == pair[1].id) {
            return Err(Error::Conflict);
        }
        Ok(objects)
    }

    fn checked_name(&self, item: &Candidate) -> Result<String> {
        let name = hex::encode(item.id);
        if self.candidate(&name, item.id)? != *item {
            return Err(Error::Conflict);
        }
        Ok(name)
    }

    pub(crate) fn sweep(&self, expected: &Revision, candidates: &[Candidate]) -> Result<()> {
        self.sweep_with(expected, candidates, |name| self.dir.remove_file(name))
    }

    fn sweep_with(
        &self,
        expected: &Revision,
        candidates: &[Candidate],
        mut unlink: impl FnMut(&str) -> std::io::Result<()>,
    ) -> Result<()> {
        let mut publisher = self.maintenance_lock()?;
        if candidates.len() > Candidate::LIMIT {
            return Err(Error::TooLarge);
        }
        if candidates.windows(2).any(|pair| pair[0].id >= pair[1].id) {
            return Err(Error::InvalidInput);
        }
        // Validate the complete plan before the first change, even if the
        // conflict is in the last object in the list.
        for item in candidates {
            self.checked_name(item)?;
        }
        self.check_revision(expected)?;
        if candidates.is_empty() {
            return Ok(());
        }

        // A restored vault may omit its lock file. Only an actual sweep
        // creates it. Fail if a publisher creates it first.
        let lock = match publisher.as_ref() {
            Some(file) => file,
            None => publisher
                .insert(self.publication_lock(OFlags::RDWR | OFlags::CREATE | OFlags::EXCL)?),
        };
        self.session_lock.sync_all()?;
        self.check_publisher(lock)?;
        self.check_revision(expected)?;

        let mut started = false;
        let outcome = candidates.iter().try_for_each(|item| {
            let name = self.checked_name(item)?;
            started = true;
            unlink(&name).map_err(Error::from)
        });
        // Once any unlink has been attempted, synchronize even on failure.
        if started && (self.session_lock.sync_all().is_err() || outcome.is_err()) {
            return Err(Error::CleanupIncomplete);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{HEAD, HEAD_LIMIT, Store};
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    impl Local {
        fn inventory(&self) -> Result<Vec<Candidate>> {
            self.scan(Candidate::LIMIT, |_| true)
        }

        fn recheck(&self, expected: &[Candidate]) -> Result<()> {
            if Candidate::stamp(&self.inventory()?) != Candidate::stamp(expected) {
                return Err(Error::Conflict);
            }
            Ok(())
        }
    }

    fn object(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    #[test]
    fn separate_opens_hold_independent_lifetime_locks() -> Result<()> {
        let tmp = tempdir()?;
        let dir = tmp.path().join("box");
        let first = Local::create(&dir)?;
        let rev = first.publish(None, b"original")?;
        let second = Local::open(&dir)?;
        assert!(matches!(first.inventory(), Err(Error::ReadOnly)));
        assert!(matches!(first.sweep(&rev, &[]), Err(Error::ReadOnly)));
        assert!(matches!(
            Local::open_for_maintenance(&dir),
            Err(Error::Conflict)
        ));
        drop(first);
        assert!(matches!(
            Local::open_for_maintenance(&dir),
            Err(Error::Conflict)
        ));
        drop(second);

        let exclusive = Local::open_for_maintenance(&dir)?;
        assert!(matches!(Local::open(&dir), Err(Error::Conflict)));
        assert!(matches!(
            Local::open_for_maintenance(&dir),
            Err(Error::Conflict)
        ));
        assert!(matches!(exclusive.prepare_create(), Err(Error::ReadOnly)));
        assert!(matches!(
            exclusive.create(&object(1), b"new"),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            exclusive.publish(Some(&rev), b"change"),
            Err(Error::ReadOnly)
        ));
        assert_eq!(exclusive.head(HEAD_LIMIT)?.0, b"original");
        let publisher = File::open(dir.join(LOCK))?;
        assert!(matches!(
            publisher.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(exclusive);

        publisher.try_lock().unwrap();
        assert!(matches!(
            Local::open_for_maintenance(&dir),
            Err(Error::Conflict)
        ));
        drop(publisher);
        Local::open(&dir)?.publish(Some(&rev), b"changed")?;
        Ok(())
    }

    #[test]
    fn dry_runs_never_create_files_and_sweeps_preserve_unrelated_names() -> Result<()> {
        let tmp = tempdir()?;
        let dir = tmp.path();
        fs::write(dir.join(HEAD), b"snapshot")?;
        fs::write(dir.join(object(2)), b"keep")?;
        fs::write(dir.join(object(1)), b"remove")?;
        let unrelated = [
            ".tmp-interrupted",
            "notes",
            &"9".repeat(63),
            &"F".repeat(64),
            &"g".repeat(64),
        ];
        for name in unrelated {
            fs::write(dir.join(name), b"unrelated")?;
        }
        let local = Local::open_for_maintenance(dir)?;
        let rev = local.head(HEAD_LIMIT)?.1;
        assert!(matches!(local.scan(1, |_| true), Err(Error::TooLarge)));
        let plan = local.inventory()?;
        assert_eq!(plan.len(), 2);
        assert_eq!((plan[0].id, plan[0].bytes), ([1; 32], 6));
        assert_eq!((plan[1].id, plan[1].bytes), ([2; 32], 4));
        assert!(local.scan(2, |_| true)? == plan);
        local.recheck(&plan)?;
        assert!(matches!(local.recheck(&plan[..1]), Err(Error::Conflict)));
        local.sweep(&rev, &[])?;
        assert!(!dir.join(LOCK).exists());
        local.sweep(&rev, &plan[..1])?;
        assert!(matches!(local.recheck(&plan), Err(Error::Conflict)));
        local.recheck(&plan[1..])?;
        assert!(!dir.join(object(1)).exists());
        assert_eq!(fs::read(dir.join(object(2)))?, b"keep");
        assert_eq!(fs::read(dir.join(HEAD))?, b"snapshot");
        assert!(matches!(
            File::open(dir.join(LOCK))?.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        for name in unrelated {
            assert_eq!(fs::read(dir.join(name))?, b"unrelated");
        }
        Ok(())
    }

    #[test]
    fn object_entries_must_be_regular_and_single_linked() -> Result<()> {
        for kind in ["link", "hardlink", "directory", "fifo"] {
            let tmp = tempdir()?;
            let dir = tmp.path();
            let local = Local::open_for_maintenance(dir)?;
            let path = dir.join(object(3));
            fs::write(dir.join(HEAD), b"untouched")?;
            match kind {
                "link" => symlink(HEAD, path)?,
                "hardlink" => fs::hard_link(dir.join(HEAD), path)?,
                "directory" => fs::create_dir(path)?,
                _ => rustix::fs::mkfifoat(&local.dir, object(3), rustix::fs::Mode::RUSR)
                    .map_err(std::io::Error::from)?,
            }
            assert!(matches!(local.inventory(), Err(Error::Corrupt)), "{kind}");
            assert_eq!(fs::read(dir.join(HEAD))?, b"untouched");
        }
        Ok(())
    }

    #[test]
    fn stale_head_or_last_candidate_stops_before_any_removal() -> Result<()> {
        let tmp = tempdir()?;
        let dir = tmp.path();
        let first = dir.join(object(1));
        let last = dir.join(object(2));
        fs::write(dir.join(HEAD), b"snapshot")?;
        fs::write(&first, b"first")?;
        fs::write(&last, b"last")?;
        let local = Local::open_for_maintenance(dir)?;
        let rev = local.head(HEAD_LIMIT)?.1;
        let plan = local.inventory()?;
        fs::write(dir.join("new"), b"same")?;
        fs::rename(dir.join("new"), &last)?;
        assert!(matches!(local.recheck(&plan), Err(Error::Conflict)));
        assert!(matches!(local.sweep(&rev, &plan), Err(Error::Conflict)));
        let plan = local.inventory()?;
        fs::write(&last, b"longer")?;
        assert!(matches!(local.sweep(&rev, &plan), Err(Error::Conflict)));
        let mut plan = local.inventory()?;
        plan.reverse();
        assert!(matches!(local.sweep(&rev, &plan), Err(Error::InvalidInput)));
        plan.reverse();
        fs::write(dir.join(HEAD), b"another")?;
        assert!(matches!(local.sweep(&rev, &plan), Err(Error::Conflict)));
        assert_eq!(fs::read(first)?, b"first");
        assert_eq!(fs::read(last)?, b"longer");
        assert!(!dir.join(LOCK).exists());
        Ok(())
    }

    #[test]
    fn replaced_publication_lock_stops_cleanup() -> Result<()> {
        let tmp = tempdir()?;
        let dir = tmp.path();
        let writer = Local::open(dir)?;
        let rev = writer.publish(None, b"original")?;
        writer.create(&object(1), b"keep")?;
        drop(writer);
        let local = Local::open_for_maintenance(dir)?;
        let plan = local.inventory()?;
        fs::rename(dir.join(LOCK), dir.join("old"))?;
        fs::write(dir.join(LOCK), b"replacement")?;
        assert!(matches!(local.sweep(&rev, &plan), Err(Error::Conflict)));
        assert_eq!(fs::read(dir.join(object(1)))?, b"keep");
        Ok(())
    }

    #[test]
    fn changes_between_unlinks_stop_the_sweep_and_report_partial_cleanup() -> Result<()> {
        let tmp = tempdir()?;
        let dir = tmp.path();
        fs::write(dir.join(HEAD), b"snapshot")?;
        fs::write(dir.join(object(1)), b"first")?;
        fs::write(dir.join(object(2)), b"second")?;
        fs::write(dir.join(object(3)), b"third")?;
        let local = Local::open_for_maintenance(dir)?;
        let rev = local.head(HEAD_LIMIT)?.1;
        let plan = local.inventory()?;
        let result = local.sweep_with(&rev, &plan, |name| {
            assert_eq!(name, object(1));
            local.dir.remove_file(name)?;
            fs::write(dir.join(object(2)), b"changed")
        });
        assert!(matches!(result, Err(Error::CleanupIncomplete)));
        assert!(!dir.join(object(1)).exists());
        assert_eq!(fs::read(dir.join(object(2)))?, b"changed");
        assert_eq!(fs::read(dir.join(object(3)))?, b"third");
        assert!(local.head(HEAD_LIMIT)?.1 == rev);
        Ok(())
    }
}
