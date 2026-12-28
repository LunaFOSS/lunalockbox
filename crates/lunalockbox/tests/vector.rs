#![cfg(all(unix, feature = "local"))]

use std::{fs, path::Path};

use lunalockbox::{
    Checkpoint, CipherId, Error, FormatVersion, Result, Vault,
    store::{HEAD, Local},
};

fn check_file(vault: &Vault<Local>, path: &str, tags: &[&str], expected: &[u8]) -> Result<()> {
    assert_eq!(vault.tags(path)?, tags);
    let mut bytes = [0; 32];
    let n = vault.read_at(path, 0, &mut bytes)?;
    assert_eq!(&bytes[..n], expected);
    Ok(())
}

// tests/fixtures/v1/generate.py creates these snapshots independently of this crate.
fn check_snapshots(cipher: CipherId, label: &str, initial: &str, successor: &str) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1");
    let password = b"public v1 test vector";
    let empty = Vault::open(
        Local::open(root.join(format!("{label}empty")))?,
        password,
        None,
    )?;
    assert_eq!(empty.cipher()?, cipher);
    assert_eq!(empty.format_version()?, FormatVersion::V1);
    empty.verify()?;
    assert!(empty.files()?.is_empty());
    let first = empty.checkpoint()?;
    assert_eq!(first.to_hex(), initial);
    drop(empty);

    // Exercise the current writer on a disposable copy of the independent v1 vault.
    let fixture = root.join(format!("{label}tagged"));
    let copy = tempfile::tempdir()?;
    for object in fs::read_dir(&fixture)? {
        let object = object?;
        fs::copy(object.path(), copy.path().join(object.file_name()))?;
    }
    let mut tagged = Vault::open(Local::open(copy.path())?, password, Some(first))?;
    assert_eq!(tagged.cipher()?, cipher);
    tagged.verify()?;
    assert_eq!(tagged.checkpoint()?.to_hex(), successor);
    let files = tagged.files()?;
    assert_eq!(files.len(), 1);
    let path = "notes/été.txt";
    let expected = b"LunaLockbox v1\n\x00\xff";
    assert_eq!(files[0].path(), path);
    assert_eq!(files[0].size(), expected.len() as u64);
    let original = ["favorite", "place:Ísland"];
    assert_eq!(tagged.format_version()?, FormatVersion::V1);
    let objects = fs::read_dir(copy.path())?.count();
    assert!(matches!(
        tagged.set_tags(path, &["provisional", "example_(series)"]),
        Err(Error::InvalidInput)
    ));
    assert_eq!(fs::read_dir(copy.path())?.count(), objects);
    assert_eq!(tagged.checkpoint()?.to_hex(), successor);
    check_file(&tagged, path, &original, expected)?;

    let added = "notes/new.txt";
    let tags = ["favorite", "later"];
    let content = b"new".as_slice();
    tagged.add(added, &tags, content.len() as u64, content)?;
    let latest = tagged.checkpoint()?;
    assert_eq!(latest.generation(), 3);
    drop(tagged);

    // An ordinary edit preserves the complete v1 identity and wrapped key.
    let prefix = if cipher == CipherId::Cascade { 112 } else { 96 };
    assert_eq!(
        &fs::read(fixture.join(HEAD))?[..prefix],
        &fs::read(copy.path().join(HEAD))?[..prefix]
    );
    let trusted = Checkpoint::from_hex(successor)?;
    let next = Vault::open(Local::open(copy.path())?, password, Some(trusted))?;
    assert!(next.checkpoint()? == latest);
    next.verify()?;
    assert_eq!(next.files()?.len(), 2);
    check_file(&next, path, &original, expected)?;
    check_file(&next, added, &tags, content)?;
    Ok(())
}

#[test]
fn xchacha20_poly1305_snapshots() -> Result<()> {
    check_snapshots(
        CipherId::XChaCha20Poly1305,
        "",
        "0100000000000000355802ac0f3f10e633ec61d4f1f82872ed0d1627de67c9bc63270d6f4a115557",
        "0200000000000000dcfae13828f8d1d85c3a52a51c90a44e3c6a68567051e6475b432d3edfe59fe3",
    )
}

#[test]
fn aes256_gcm_siv_snapshots() -> Result<()> {
    check_snapshots(
        CipherId::Aes256GcmSiv,
        "aes-",
        "01000000000000004ca26d10c1a5e61c556b697ec17d52b76fa93c985a089a2920026dc4857cb252",
        "020000000000000095db640ae881205f99b22b0f916d41fe32a604902b088b9dba64bf409dc3955a",
    )
}

#[test]
fn cascade_snapshots() -> Result<()> {
    check_snapshots(
        CipherId::Cascade,
        "cascade-",
        "0100000000000000fe72e23161bdc64fb3a10ea4b556ca5293a09f6339d2cab521df81ed6e0f79b1",
        "020000000000000069df30a1230bfae82a9f798cf8fc185d1db5dc85bd23348b3ece9e7b236f0a13",
    )
}
