#![cfg(all(unix, feature = "local"))]

use std::{collections::BTreeMap, ffi::OsString, fs, os::unix::fs::PermissionsExt, path::Path};

use lunalockbox::{
    Checkpoint, CipherId, Error, Result, Vault,
    store::{HEAD, Local, Store},
};
use tempfile::tempdir;

const PW: &[u8] = b"disposable cleanup test";
const CHUNK: usize = 1024 * 1024;

fn contents(path: &Path) -> Result<BTreeMap<OsString, Vec<u8>>> {
    fs::read_dir(path)?
        .map(|item| {
            let item = item?;
            Ok((item.file_name(), fs::read(item.path())?))
        })
        .collect()
}

#[test]
fn preview_and_apply_remove_only_unreferenced_pages_and_chunks() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("vault");
    let mut vault = Vault::create_with_cipher(Local::create(&path)?, PW, CipherId::Cascade)?;
    let initial = vault.checkpoint()?;
    let payload = vec![0x58; CHUNK + 13];
    vault.add("old", &["draft"], payload.len() as u64, &payload[..])?;
    let mut unused = contents(&path)?;
    unused.retain(|name, _| name.len() == 64);
    // Two chunks, one file page and one dictionary page.
    assert_eq!(unused.len(), 4);
    vault.remove("old")?;
    vault.add("kept", &["done"], 1, &b"s"[..])?;
    let current = vault.checkpoint()?;
    assert!(matches!(vault.prune_plan(), Err(Error::ReadOnly)));

    let saved = root.path().join("trusted");
    current.save_new(&saved)?;
    assert!(matches!(initial.save_new(&saved), Err(Error::Conflict)));
    assert_eq!(fs::metadata(&saved)?.permissions().mode() & 0o077, 0);
    assert!(Checkpoint::from_hex(fs::read_to_string(saved)?.trim())? == current);
    assert!(matches!(
        current.save_new(path.join("token")),
        Err(Error::InvalidInput)
    ));
    drop(vault);

    // Cascade records carry a 24-byte nonce and two 16-byte tags.
    let overhead = 56;
    let orphan = "f".repeat(64);
    let minimal = vec![0x33; overhead + 1];
    Local::open(&path)?.create(&orphan, &minimal)?;
    unused.insert(orphan.into(), minimal);
    fs::write(path.join("a".repeat(64)), vec![0; overhead])?;
    fs::write(path.join("b".repeat(64)), vec![0; CHUNK + overhead + 1])?;
    fs::write(path.join("notes"), b"untouched")?;
    let mut expected = contents(&path)?;
    let mut maintenance = Vault::open(Local::open_for_maintenance(&path)?, PW, Some(current))?;
    let mut input = &b"p"[..];
    assert!(matches!(
        maintenance.add("extra", &[], 1, &mut input),
        Err(Error::ReadOnly)
    ));
    assert_eq!(input, b"p");
    let plan = maintenance.prune_plan()?;
    assert_eq!(plan.objects(), unused.len());
    assert_eq!(
        plan.bytes(),
        unused.values().map(|v| v.len() as u64).sum::<u64>()
    );
    drop(plan);
    assert!(matches!(
        maintenance.prune_plan()?.apply(initial),
        Err(Error::History)
    ));
    assert!(contents(&path)? == expected);

    maintenance.prune_plan()?.apply(current)?;
    assert!(maintenance.checkpoint()? == current);
    assert_eq!(maintenance.prune_plan()?.objects(), 0);
    for name in unused.keys() {
        expected.remove(name);
    }
    assert!(contents(&path)? == expected);
    drop(maintenance);

    // Removing old ciphertext must not break the checkpoint chain in the head.
    let reopened = Vault::open(Local::open(&path)?, PW, Some(initial))?;
    assert!(reopened.checkpoint()? == current);
    assert_eq!(reopened.tags("kept")?, ["done"]);
    reopened.verify()
}

#[test]
fn preview_reauthenticates_current_metadata_pages_after_unlock() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("vault");
    let mut vault = Vault::create(Local::create(&path)?, PW)?;
    // Cross the 2,048-slot dictionary page boundary without any file chunks.
    let tags: Vec<_> = (0..2049).map(|i| format!("live:{i}")).collect();
    let names: Vec<_> = tags.iter().map(String::as_str).collect();
    vault.add("empty", &names, 0, &b""[..])?;
    let current = vault.checkpoint()?;
    drop(vault);
    let mut pages = contents(&path)?;
    pages.retain(|name, _| name.len() == 64);
    assert_eq!(pages.len(), 3);
    let orphan = "f".repeat(64);
    Local::open(&path)?.create(&orphan, &[1; 90])?;
    let mut maintenance = Vault::open(Local::open_for_maintenance(&path)?, PW, Some(current))?;
    for (name, mut data) in pages {
        let plan = maintenance.prune_plan()?;
        assert_eq!(plan.objects(), 1);
        let page = path.join(name);
        data[0] ^= 1;
        let replacement = path.join("replacement");
        fs::write(&replacement, &data)?;
        fs::rename(replacement, &page)?;
        assert!(matches!(plan.apply(current), Err(Error::Conflict)));
        assert!(maintenance.prune_plan().is_err());
        fs::remove_file(&page)?;
        assert!(matches!(maintenance.prune_plan(), Err(Error::Corrupt)));
        data[0] ^= 1;
        fs::write(&page, data)?;
    }
    assert_eq!(fs::read(path.join(orphan))?, [1; 90]);
    maintenance.verify()
}

#[test]
fn a_damaged_or_missing_live_chunk_blocks_cleanup() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("vault");
    let mut vault = Vault::create(Local::create(&path)?, PW)?;
    let data = vec![0; CHUNK + 13];
    vault.add("live", &[], data.len() as u64, data.as_slice())?;
    let current = vault.checkpoint()?;
    drop(vault);
    let (last, mut bytes) = contents(&path)?
        .into_iter()
        .find(|(name, bytes)| name.len() == 64 && bytes.len() == 13 + 40)
        .unwrap();
    let orphan = "f".repeat(64);
    Local::open(&path)?.create(&orphan, &[1; 90])?;
    let mut maintenance = Vault::open(Local::open_for_maintenance(&path)?, PW, Some(current))?;
    bytes[0] ^= 1;
    fs::write(path.join(&last), bytes)?;
    assert!(matches!(
        maintenance.prune_plan(),
        Err(Error::Authentication)
    ));
    fs::remove_file(path.join(&last))?;
    assert!(matches!(maintenance.prune_plan(), Err(Error::Corrupt)));
    assert_eq!(fs::read(path.join(orphan))?, [1; 90]);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn an_unlink_failure_closes_maintenance_and_requires_a_new_plan() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("vault");
    let mut vault = Vault::create(Local::create(&path)?, PW)?;
    vault.add("file", &[], 1, &b"x"[..])?;
    vault.remove("file")?;
    let current = vault.checkpoint()?;
    drop(vault);
    let mut maintenance = Vault::open(Local::open_for_maintenance(&path)?, PW, Some(current))?;
    let plan = maintenance.prune_plan()?;
    assert_eq!(plan.objects(), 2);
    // Leave the inventory readable and deny only the removal. A privileged
    // runner can still write the directory, so probe that case separately.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o500))?;
    let privileged = fs::write(path.join("probe"), []).is_ok();
    let result = plan.apply(current);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    if privileged {
        eprintln!("skipped unlink denial because the runner bypasses directory permissions");
        result?;
    } else {
        assert!(matches!(result, Err(Error::CleanupIncomplete)));
        assert!(matches!(maintenance.verify(), Err(Error::Closed)));
    }
    drop(maintenance);
    let mut retry = Vault::open(Local::open_for_maintenance(&path)?, PW, Some(current))?;
    let plan = retry.prune_plan()?;
    assert_eq!(plan.objects(), if privileged { 0 } else { 2 });
    plan.apply(current)?;
    retry.verify()
}

#[test]
fn a_plan_becomes_invalid_when_the_head_or_a_live_chunk_changes() -> Result<()> {
    let root = tempdir()?;
    let path = root.path().join("vault");
    let mut vault = Vault::create(Local::create(&path)?, PW)?;
    let old_head = fs::read(path.join(HEAD))?;
    vault.add("live", &[], 1, &b"x"[..])?;
    let current = vault.checkpoint()?;
    drop(vault);
    let (live, bytes) = contents(&path)?
        .into_iter()
        .find(|(name, data)| name.len() == 64 && data.len() == 1 + 40)
        .unwrap();
    let orphan = "f".repeat(64);
    Local::open(&path)?.create(&orphan, &[1; 90])?;
    let mut maintenance = Vault::open(Local::open_for_maintenance(&path)?, PW, Some(current))?;
    let plan = maintenance.prune_plan()?;
    fs::write(path.join(&live), b"truncated")?;
    assert!(matches!(plan.apply(current), Err(Error::Conflict)));
    fs::write(path.join(&live), bytes)?;
    let plan = maintenance.prune_plan()?;
    fs::write(path.join(HEAD), old_head)?;
    assert!(matches!(plan.apply(current), Err(Error::Conflict)));
    assert!(matches!(maintenance.prune_plan(), Err(Error::Conflict)));
    assert_eq!(fs::read(path.join(orphan))?, [1; 90]);
    Ok(())
}
