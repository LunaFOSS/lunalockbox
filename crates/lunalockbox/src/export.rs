//! Explicit plaintext export to a trusted local directory. Only trusted users
//! may change its entries or inherited ACLs. On systems without anonymous
//! staging, a crash or a failed cleanup may leave a private plaintext file.

use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use cap_std::fs::{Dir, MetadataExt};
use rustix::fs::{self, Mode, OFlags};

use crate::store::local::{PendingFile, install_new, parent_and_name};
use crate::{Error, Result};

/// The writer must authenticate all content before returning success.
/// On an uncertain publication, inspect the destination before retrying.
pub fn export(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    // Path::file_name would silently discard these directory suffixes.
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.ends_with(b"/") || raw.ends_with(b"/.") {
        return Err(Error::InvalidInput);
    }
    let (dir, name) = parent_and_name(path)?;
    check_destination(&dir, name)?;

    #[cfg(target_os = "linux")]
    if let Some(mut file) = anonymous_file(&dir)? {
        write_private(&dir, &mut file, write)?;
        link_anonymous(&file, &dir, name)?;
        return crate::store::local::sync_directory(&dir);
    }
    export_named(&dir, name, write)
}

// Avoid decrypting anything for an existing target. Publication independently
// enforces exclusivity if another writer races this check.
pub(crate) fn check_destination(dir: &Dir, name: &Path) -> Result<()> {
    check_output_directory(dir)?;
    require_absent(dir, name, Error::Conflict)
}

// Walk up from the open directory, so aliases and symlinks in the supplied
// path cannot hide a vault. At the filesystem root, ".." names the same inode.
// This guards against mistakes. The caller must still choose a trusted location.
pub(crate) fn check_output_directory(dir: &Dir) -> Result<()> {
    let mut current = dir.try_clone()?;
    let mut metadata = current.dir_metadata()?;
    loop {
        check_no_marker(&current)?;
        let parent = current.open_parent_dir(cap_std::ambient_authority())?;
        let next = parent.dir_metadata()?;
        if metadata.dev() == next.dev() && metadata.ino() == next.ino() {
            return Ok(());
        }
        current = parent;
        metadata = next;
    }
}

// Even a stray or damaged marker blocks export. Never open it to decide.
pub(crate) fn check_no_marker(dir: &Dir) -> Result<()> {
    require_absent(dir, Path::new(crate::store::HEAD), Error::InvalidInput)
}

fn require_absent(dir: &Dir, name: &Path, exists: Error) -> Result<()> {
    match dir.symlink_metadata(name) {
        Ok(_) => Err(exists),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::Unavailable),
    }
}

fn write_private(
    dir: &Dir,
    file: &mut File,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    // Some filesystems ignore the requested mode. Check before releasing plaintext.
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::Unsupported);
    }
    write(file)?;
    file.sync_all()?;
    // An export can take a long time. Refuse to publish if a vault appeared.
    check_output_directory(dir)
}

#[cfg(target_os = "linux")]
fn anonymous_file(dir: &Dir) -> Result<Option<File>> {
    use rustix::io::Errno;
    // O_EXCL on an O_TMPFILE would prevent later publication.
    let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
    match fs::openat(dir, ".", flags, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(Errno::OPNOTSUPP | Errno::ISDIR | Errno::INVAL | Errno::NOENT) => Ok(None),
        Err(_) => Err(Error::Unavailable),
    }
}

#[cfg(target_os = "linux")]
fn link_anonymous(file: &File, dir: &Dir, name: &Path) -> Result<()> {
    use crate::store::local::publication_error;
    use rustix::fs::AtFlags;
    use rustix::io::Errno;
    use std::os::fd::AsRawFd;

    match fs::linkat(file, "", dir, name, AtFlags::EMPTY_PATH) {
        // Older kernels can require extra privileges for AT_EMPTY_PATH.
        // Follow only this still-open descriptor through the host's procfs.
        Err(Errno::NOENT | Errno::PERM) => {
            let source = format!("/proc/self/fd/{}", file.as_raw_fd());
            fs::linkat(fs::CWD, source, dir, name, AtFlags::SYMLINK_FOLLOW)
        }
        result => result,
    }
    .map_err(|error| publication_error(error.into()))
}

pub(crate) fn staging_name() -> Result<String> {
    let nonce = crate::crypto::random::<16>()?;
    Ok(format!(".export-{}", hex::encode(nonce)))
}

fn export_named(dir: &Dir, name: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let temp = staging_name()?;
    if name == Path::new(&temp) {
        return Err(Error::Conflict);
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let fd =
        fs::openat(dir, &temp, flags, Mode::RUSR | Mode::WUSR).map_err(|_| Error::Unavailable)?;
    let pending = PendingFile::new(dir, &temp);
    let mut file = File::from(fd);
    write_private(dir, &mut file, write)?;
    drop(file);
    pending.finish(install_new(dir, &temp, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn interrupted_export_never_publishes_a_partial_file() -> Result<()> {
        use std::process::{self, Command};
        const MODE: &str = "LUNALOCKBOX_TEST_EXPORT_STOP";
        const STOP: i32 = 74;
        if let Ok(mode) = std::env::var(MODE) {
            let path = Path::new("dest");
            let interrupt = |file: &mut File| -> Result<()> {
                file.write_all(b"partial")?;
                process::exit(STOP);
            };
            if mode == "named" {
                let (dir, name) = parent_and_name(path)?;
                return export_named(&dir, name, interrupt);
            }
            return export(path, interrupt);
        }
        for mode in ["default", "named"] {
            let dir = tempdir()?;
            let child = Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "export::tests::interrupted_export_never_publishes_a_partial_file",
                ])
                .current_dir(dir.path())
                .env(MODE, mode)
                .output()?;
            assert_eq!(child.status.code(), Some(STOP), "{child:?}");
            let entries = std::fs::read_dir(dir.path())?.collect::<std::io::Result<Vec<_>>>()?;
            assert!(entries.len() <= 1);
            if mode == "named" {
                assert_eq!(entries.len(), 1);
            }
            for entry in entries {
                assert!(
                    entry
                        .file_name()
                        .as_encoded_bytes()
                        .starts_with(b".export-")
                );
                assert_eq!(entry.metadata()?.permissions().mode() & 0o077, 0);
                assert_eq!(std::fs::read(entry.path())?, b"partial");
            }
        }
        Ok(())
    }

    #[test]
    fn a_failed_writer_never_publishes_a_prefix() {
        let parent = tempdir().unwrap();
        let path = parent.path().join("dest");
        let fail = |file: &mut File| {
            file.write_all(b"prefix")?;
            assert!(!path.exists());
            Err(Error::Authentication)
        };
        assert!(matches!(export(&path, fail), Err(Error::Authentication)));
        let (dir, name) = parent_and_name(&path).unwrap();
        assert!(matches!(
            export_named(&dir, name, fail),
            Err(Error::Authentication)
        ));
        assert_eq!(parent.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn private_output_and_existing_targets_are_preserved() {
        let parent = tempdir().unwrap();
        for suffix in ["dest/", "dest/."] {
            let destination = parent.path().join(suffix);
            assert!(matches!(
                export(&destination, |_| panic!("ambiguous destination")),
                Err(Error::InvalidInput)
            ));
        }
        let path = parent.path().join("dest");
        export(&path, |file| {
            file.write_all(b"complete")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let link = parent.path().join("link");
        symlink(&path, &link).unwrap();
        for target in [&path, &link] {
            assert!(matches!(
                export(target, |_| panic!("already exists")),
                Err(Error::Conflict)
            ));
        }
        assert_eq!(std::fs::read(path).unwrap(), b"complete");
    }

    #[test]
    fn nested_vault_destination_stops_before_staging() -> Result<()> {
        let root = tempdir()?;
        let vault = root.path().join("vault");
        let nested = vault.join("a/b");
        std::fs::create_dir_all(&nested)?;
        symlink("missing", vault.join(crate::store::HEAD))?;
        let alias = root.path().join("alias");
        symlink(vault.join("a"), &alias)?;
        for dir in [&nested, &alias.join("b")] {
            let result = export(&dir.join("dest"), |_| panic!("unexpected plaintext"));
            assert!(matches!(result, Err(Error::InvalidInput)));
        }
        assert_eq!(nested.read_dir()?.count(), 0);
        export(&root.path().join("outside"), |_| Ok(()))
    }

    #[test]
    fn staging_must_be_private_before_the_writer_runs() -> Result<()> {
        let parent = tempdir()?;
        let (dir, _) = parent_and_name(&parent.path().join("dest"))?;
        let mut file = tempfile::tempfile_in(parent.path())?;
        file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        let result = write_private(&dir, &mut file, |_| panic!("insecure staging"));
        assert!(matches!(result, Err(Error::Unsupported)));
        Ok(())
    }

    #[test]
    fn vault_appearing_during_export_prevents_publication_and_cleans_up() -> Result<()> {
        for named in [false, true] {
            let parent = tempdir()?;
            let path = parent.path().join("dest");
            let marker = parent.path().join(crate::store::HEAD);
            let writer = |file: &mut File| {
                file.write_all(b"private")?;
                std::fs::write(&marker, b"new vault")?;
                Ok(())
            };
            let result = if named {
                let (dir, name) = parent_and_name(&path)?;
                export_named(&dir, name, writer)
            } else {
                export(&path, writer)
            };
            assert!(matches!(result, Err(Error::InvalidInput)));
            assert_eq!(std::fs::read(marker)?, b"new vault");
            assert_eq!(parent.path().read_dir()?.count(), 1);
        }
        Ok(())
    }

    #[test]
    fn named_staging_is_private_and_publishes_a_complete_file() {
        let parent = tempdir().unwrap();
        let path = parent.path().join("dest");
        let (dir, name) = parent_and_name(&path).unwrap();
        export_named(&dir, name, |file| {
            assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
            file.write_all(b"complete")?;
            assert!(!path.exists());
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"complete");
        assert_eq!(parent.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn another_writer_winning_the_race_keeps_its_file() {
        let parent = tempdir().unwrap();
        for named in [false, true] {
            let path = parent.path().join(if named { "named" } else { "default" });
            let writer = |file: &mut File| {
                file.write_all(b"ours")?;
                std::fs::write(&path, b"theirs")?;
                Ok(())
            };
            let result = if named {
                let (dir, name) = parent_and_name(&path).unwrap();
                export_named(&dir, name, writer)
            } else {
                export(&path, writer)
            };
            assert!(matches!(result, Err(Error::Conflict)));
            assert_eq!(std::fs::read(path).unwrap(), b"theirs");
        }
        assert_eq!(parent.path().read_dir().unwrap().count(), 2);
    }
}
