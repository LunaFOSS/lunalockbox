#![cfg(all(unix, feature = "local"))]

use lunalockbox::{
    CipherId, Error, Result, Vault,
    store::{HEAD, Local},
};
use std::{fs, path::Path};
use tempfile::tempdir;

const CURRENT: &[u8] = b"disposable password";
const NEW: &[u8] = b"disposable password\0";
const FILE: &[u8] = &[0x5a; 4096];

// This fixture has one payload object, larger than its heads.
fn chunk(dir: &Path) -> Result<(std::ffi::OsString, Vec<u8>)> {
    let mut found = None;
    for item in fs::read_dir(dir)? {
        let item = item?;
        if item.metadata()?.len() >= FILE.len() as u64 {
            assert!(found.is_none(), "unexpected second payload");
            found = Some((item.file_name(), fs::read(item.path())?));
        }
    }
    Ok(found.expect("missing payload"))
}

#[test]
fn changing_password_keeps_chunks_continuity_and_the_open_session() -> Result<()> {
    for (cipher, prefix) in [
        (CipherId::XChaCha20Poly1305, 96),
        (CipherId::Aes256GcmSiv, 96),
        (CipherId::Cascade, 112),
    ] {
        let root = tempdir()?;
        let dir = root.path().join("vault");
        let mut vault = Vault::create_with_cipher(Local::create(&dir)?, CURRENT, cipher)?;
        vault.add("file", &["draft"], FILE.len() as u64, FILE)?;
        let before = vault.checkpoint()?;
        let original = fs::read(dir.join(HEAD))?;
        let payload = chunk(&dir)?;

        vault.change_password(CURRENT, NEW)?;
        let changed = fs::read(dir.join(HEAD))?;
        assert_eq!(&original[..24], &changed[..24], "identity changed");
        assert_ne!(
            &original[prefix - 24..prefix],
            &changed[prefix - 24..prefix]
        );
        assert!(chunk(&dir)? == payload);
        assert_eq!(vault.checkpoint()?.generation(), before.generation() + 1);
        assert!(matches!(
            Vault::open(Local::open(&dir)?, CURRENT, None),
            Err(Error::Authentication)
        ));

        // A later commit must keep the replacement wrapping.
        vault.verify()?;
        vault.set_tags("file", &["final"])?;
        let latest = vault.checkpoint()?;
        drop(vault);
        assert_eq!(&fs::read(dir.join(HEAD))?[..prefix], &changed[..prefix]);
        let mut reopened = Vault::open(Local::open(&dir)?, NEW, Some(before))?;
        assert!(reopened.checkpoint()? == latest);
        assert_eq!(reopened.cipher()?, cipher);
        assert_eq!(reopened.tags("file")?, ["final"]);
        let mut buf = [0; FILE.len()];
        assert_eq!(reopened.read_at("file", 0, &mut buf)?, FILE.len());
        assert!(buf.as_slice() == FILE);

        // Editing the tags again must keep the new password.
        reopened.set_tags("file", &["draft"])?;
        drop(reopened);
        assert_eq!(&fs::read(dir.join(HEAD))?[..prefix], &changed[..prefix]);
        let restored = Vault::open(Local::open(&dir)?, NEW, Some(latest))?;
        assert_eq!(restored.tags("file")?, ["draft"]);
        restored.verify()?;
    }
    Ok(())
}

#[test]
fn invalid_credentials_leave_the_session_and_storage_unchanged() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut vault = Vault::create(Local::create(&dir)?, CURRENT)?;
    let initial = vault.checkpoint()?;
    let head = fs::read(dir.join(HEAD))?;
    let objects = fs::read_dir(&dir)?.count();
    for invalid in [&b""[..], &[0; 4097]] {
        assert!(matches!(
            vault.change_password(invalid, NEW),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            vault.change_password(CURRENT, invalid),
            Err(Error::InvalidInput)
        ));
    }
    assert!(matches!(
        vault.change_password(CURRENT, CURRENT),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        vault.change_password(b"wrong", NEW),
        Err(Error::Authentication)
    ));
    assert!(vault.checkpoint()? == initial);
    assert_eq!(fs::read(dir.join(HEAD))?, head);
    assert_eq!(fs::read_dir(&dir)?.count(), objects);
    Ok(())
}

#[test]
fn a_stale_password_change_cannot_replace_a_newer_one() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut winner = Vault::create(Local::create(&dir)?, CURRENT)?;
    let mut stale = Vault::open(Local::open(&dir)?, CURRENT, None)?;
    winner.change_password(CURRENT, NEW)?;
    let head = fs::read(dir.join(HEAD))?;
    assert!(matches!(
        stale.change_password(CURRENT, b"losing password"),
        Err(Error::Conflict)
    ));
    assert!(matches!(stale.checkpoint(), Err(Error::Closed)));
    assert_eq!(fs::read(dir.join(HEAD))?, head);
    Vault::open(Local::open(&dir)?, NEW, Some(winner.checkpoint()?))?.verify()
}
