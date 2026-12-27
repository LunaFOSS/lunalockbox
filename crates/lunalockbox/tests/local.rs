#![cfg(all(unix, feature = "local"))]

use std::fs;
use std::path::{Path, PathBuf};

use lunalockbox::{Checkpoint, CipherId, Error, Query, Result, Vault, store::Local};
use tempfile::tempdir;

const PASSWORD: &[u8] = b"disposable integration password";
const ORIGINAL: &str = "unsorted/draft_scan.tif";
const MOVED: &str = "private_album/snow_scene.PNG";
const ARTIST: &str = "artist:winter_studio";
const MARKER: &[u8] = b"private file content for both chunks";
const CHUNK: usize = 1024 * 1024;
const TAIL: usize = 8192;

// Both file chunks are larger than any catalog in this fixture. Identify
// them by size, without needing access to private file IDs or key material.
fn chunks(dir: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut objects = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.metadata()?.len() >= TAIL as u64 {
            objects.push((entry.path(), fs::read(entry.path())?));
        }
    }
    objects.sort_by_key(|(_, bytes)| bytes.len());
    assert_eq!(objects.len(), 2);
    Ok(objects)
}

fn check_storage(dir: &Path) -> Result<()> {
    let secrets = [
        PASSWORD,
        ORIGINAL.as_bytes(),
        MOVED.as_bytes(),
        b"snow_scene.PNG",
        b"unsorted",
        b"awaiting_review",
        ARTIST.as_bytes(),
        MARKER,
    ];
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        assert!(entry.file_type()?.is_file());
        let name = entry.file_name();
        let data = fs::read(entry.path())?;
        for bytes in [name.as_encoded_bytes(), data.as_slice()] {
            for secret in secrets {
                assert!(!bytes.windows(secret.len()).any(|window| window == secret));
            }
        }
    }
    Ok(())
}

#[test]
fn tagged_file_survives_move_and_late_corruption_never_publishes_a_prefix() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut vault = Vault::create_with_cipher(Local::create(&dir)?, PASSWORD, CipherId::Cascade)?;
    let ancestor = vault.checkpoint()?.to_hex();
    let mut source = vec![0x51; CHUNK + TAIL];
    source[CHUNK..].fill(0x93);
    for start in [0, CHUNK] {
        source[start..start + MARKER.len()].copy_from_slice(MARKER);
    }
    let size = source.len() as u64;
    vault.add(ORIGINAL, &["awaiting_review"], size, source.as_slice())?;
    let before = chunks(&dir)?;
    vault.set_tags(ORIGINAL, &["snowfall", ARTIST])?;
    vault.rename(ORIGINAL, MOVED)?;
    vault.add("blank.png", &[ARTIST], 0, &[][..])?;
    assert!(matches!(
        vault.rename(MOVED, "blank.png"),
        Err(Error::Conflict)
    ));
    let latest = vault.checkpoint()?;
    drop(vault);
    assert!(
        chunks(&dir)? == before,
        "metadata edits rewrote file chunks"
    );
    check_storage(&dir)?;

    assert!(matches!(
        Vault::open(Local::open(&dir)?, b"wrong password", None),
        Err(Error::Authentication)
    ));
    let trusted = Checkpoint::from_hex(&ancestor)?;
    let vault = Vault::open(Local::open(&dir)?, PASSWORD, Some(trusted))?;
    assert_eq!(vault.cipher()?, CipherId::Cascade);
    assert!(vault.checkpoint()? == latest);
    let query =
        Query::parse("(artist:winter_studio | landscape) -awaiting_review ext:png size:>1MiB")?;
    assert_eq!(vault.tag_counts("artist:")?.get(ARTIST), Some(&2));
    assert_eq!(vault.tag_counts("")?.len(), 2);
    assert!(vault.tag_counts("no:")?.is_empty());
    assert!(matches!(
        vault.extract(MOVED, dir.join("bad")),
        Err(Error::InvalidInput)
    ));
    assert!(!dir.join("bad").exists());
    let mut matches = vault.search(&query)?;
    let file = matches.next().expect("the moved file should match");
    assert_eq!(file.path(), MOVED);
    assert_eq!(file.size(), size);
    assert_eq!(vault.tags(file.path())?, &[ARTIST, "snowfall"]);
    assert!(matches.next().is_none());

    let mut buffer = [0xa5; 64];
    let offset = CHUNK - 19;
    assert_eq!(vault.read_at(MOVED, offset as u64, &mut buffer)?, 64);
    assert_eq!(buffer, source[offset..offset + 64]);
    assert_eq!(vault.read_at(MOVED, size - 3, &mut buffer)?, 3);
    assert_eq!(buffer[..3], source[source.len() - 3..]);
    assert_eq!(vault.read_at(MOVED, size, &mut buffer)?, 0);
    vault.verify()?;

    let out = root.path().join("export");
    vault.extract(MOVED, &out)?;
    assert!(fs::read(&out)? == source);
    fs::write(&out, b"existing")?;
    assert!(matches!(vault.extract(MOVED, &out), Err(Error::Conflict)));
    assert_eq!(fs::read(&out)?, b"existing");

    // Only the second chunk changes. The reader copies some valid bytes
    // from the first before authentication of the next chunk fails.
    let (tail_path, mut tail) = before.into_iter().next().unwrap();
    tail[0] ^= 1;
    fs::write(tail_path, tail)?;
    buffer.fill(0xa5);
    assert!(matches!(
        vault.read_at(MOVED, offset as u64, &mut buffer),
        Err(Error::Authentication)
    ));
    assert_eq!(buffer, [0; 64]);
    assert!(matches!(vault.verify(), Err(Error::Authentication)));
    let failed = root.path().join("incomplete");
    assert!(matches!(
        vault.extract(MOVED, &failed),
        Err(Error::Authentication)
    ));
    assert!(!failed.exists());
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    Ok(())
}

#[test]
fn large_reads_and_exports_preserve_order_and_discard_failed_output() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut vault =
        Vault::create_with_cipher(Local::create(&dir)?, PASSWORD, CipherId::Aes256GcmSiv)?;
    let size = 9 * CHUNK + TAIL;
    let mut source = vec![0; size];
    for (index, word) in source.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *word = (index as u64).to_le_bytes();
    }
    vault.add(ORIGINAL, &[], size as u64, source.as_slice())?;

    // The range starts inside the second chunk and ends partway through the tenth.
    let start = CHUNK + 37;
    let end = size - 113;
    let mut buffer = vec![0xa5; size - start + 64];
    let n = vault.read_at(ORIGINAL, start as u64, &mut buffer[..end - start])?;
    assert_eq!(n, end - start);
    assert!(buffer[..n] == source[start..end]);
    let n = vault.read_at(ORIGINAL, (size - 61) as u64, &mut buffer[..128])?;
    assert_eq!(n, 61);
    assert_eq!(buffer[..n], source[size - 61..]);
    assert_eq!(vault.read_at(ORIGINAL, u64::MAX, &mut buffer[..128])?, 0);
    vault.verify()?;
    let export = root.path().join("complete");
    vault.extract(ORIGINAL, &export)?;
    assert!(fs::read(export)? == source);
    drop(source);

    // Only the last chunk is larger than the catalogs and smaller than a full chunk.
    let mut damaged = 0;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if (TAIL as u64..CHUNK as u64).contains(&entry.metadata()?.len()) {
            let mut tail = fs::read(entry.path())?;
            tail[TAIL - 1] ^= 1;
            fs::write(entry.path(), tail)?;
            damaged += 1;
        }
    }
    assert_eq!(damaged, 1);
    buffer.fill(0xa5);
    assert!(matches!(
        vault.read_at(ORIGINAL, start as u64, &mut buffer),
        Err(Error::Authentication)
    ));
    assert!(buffer.iter().all(|&byte| byte == 0));
    assert!(matches!(vault.verify(), Err(Error::Authentication)));
    let failed = root.path().join("incomplete");
    assert!(matches!(
        vault.extract(ORIGINAL, &failed),
        Err(Error::Authentication)
    ));
    assert!(!failed.exists());
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    Ok(())
}

#[test]
fn stale_publication_closes_the_writer_and_a_trusted_checkpoint_detects_full_rollback() -> Result<()>
{
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut writer =
        Vault::create_with_cipher(Local::create(&dir)?, PASSWORD, CipherId::Aes256GcmSiv)?;
    writer.add(ORIGINAL, &["awaiting_review"], MARKER.len() as u64, MARKER)?;
    let old = writer.checkpoint()?;
    let mut stale = Vault::open(Local::open(&dir)?, PASSWORD, None)?;
    let backup = root.path().join("backup");
    fs::create_dir(&backup)?;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        fs::copy(entry.path(), backup.join(entry.file_name()))?;
    }

    writer.set_tags(ORIGINAL, &[ARTIST])?;
    let current = writer.checkpoint()?;
    assert!(current != old);
    let winning_head = fs::read(dir.join("head.llb"))?;
    assert!(matches!(stale.remove(ORIGINAL), Err(Error::Conflict)));
    assert!(matches!(stale.files(), Err(Error::Closed)));
    assert!(matches!(stale.checkpoint(), Err(Error::Closed)));
    assert_eq!(fs::read(dir.join("head.llb"))?, winning_head);
    drop(writer);

    // The whole earlier directory still authenticates in isolation.
    let restored = Vault::open(Local::open(&backup)?, PASSWORD, None)?;
    assert_eq!(restored.cipher()?, CipherId::Aes256GcmSiv);
    assert!(restored.checkpoint()? == old);
    assert_eq!(restored.tags(ORIGINAL)?, &["awaiting_review"]);
    restored.verify()?;
    let recovered = root.path().join("recovered");
    restored.extract(ORIGINAL, &recovered)?;
    assert_eq!(fs::read(recovered)?, MARKER);
    drop(restored);
    assert!(matches!(
        Vault::open(Local::open(&backup)?, PASSWORD, Some(current)),
        Err(Error::History)
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires two independent mounts of the same disposable SMB share"]
fn mounted_smb_rechecks_a_newly_created_directory() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let first = PathBuf::from(std::env::var_os("LLB_TEST_SMB_A").expect("first mount"));
    let second = PathBuf::from(std::env::var_os("LLB_TEST_SMB_B").expect("second mount"));
    assert_ne!(first.metadata()?.dev(), second.metadata()?.dev());
    let root = tempfile::tempdir_in(first)?;
    let peer = second.join(root.path().file_name().unwrap());
    assert!(peer.is_dir());
    // Prime the second mount's negative directory entry before the other
    // client creates it. A normal open must see the new directory.
    let path = peer.join("vault");
    assert!(!path.try_exists()?);
    fs::create_dir(root.path().join("vault"))?;
    drop(Local::open(&path)?);
    let absent = peer.join("absent");
    assert!(matches!(Local::open(&absent), Err(Error::Unavailable)));
    assert!(!absent.try_exists()?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires two independent mounts of the same disposable SMB share"]
fn mounted_smb_reads_across_mounts_and_refuses_all_mutations() -> Result<()> {
    use lunalockbox::store::{HEAD_LIMIT, Revision, Store};
    use std::os::unix::fs::MetadataExt;

    let first = PathBuf::from(std::env::var_os("LLB_TEST_SMB_A").expect("first mount"));
    let second = PathBuf::from(std::env::var_os("LLB_TEST_SMB_B").expect("second mount"));
    assert_ne!(first.metadata()?.dev(), second.metadata()?.dev());
    let root = tempfile::tempdir_in(first)?;
    let path = root.path().join("vault");
    let peer = second.join(root.path().file_name().unwrap()).join("vault");
    assert!(matches!(Local::create(&path), Err(Error::ReadOnly)));
    assert!(!path.try_exists()?);

    // The share itself permits changes. Populate it outside the provider.
    let scratch = tempdir()?;
    let src = scratch.path().join("vault");
    let mut writer = Vault::create(Local::create(&src)?, PASSWORD)?;
    writer.add(ORIGINAL, &[ARTIST], MARKER.len() as u64, MARKER)?;
    let pin = writer.checkpoint()?;
    drop(writer);
    fs::create_dir(&path)?;
    for entry in fs::read_dir(&src)? {
        let entry = entry?;
        fs::copy(entry.path(), path.join(entry.file_name()))?;
    }

    let mounted = Local::open(&path)?;
    let (head, revision) = mounted.head(HEAD_LIMIT)?;
    assert!(!revision.is_writable());
    assert!(matches!(mounted.prepare_create(), Err(Error::ReadOnly)));
    assert!(matches!(mounted.prepare_update(), Err(Error::ReadOnly)));
    let name = "a".repeat(64);
    assert!(matches!(
        mounted.create(&name, b"test"),
        Err(Error::ReadOnly)
    ));
    assert!(!path.join(name).try_exists()?);
    assert!(matches!(mounted.publish(None, &head), Err(Error::ReadOnly)));
    let token = Revision(vec![1]);
    assert!(matches!(
        mounted.publish(Some(&token), &head),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(
        Local::open_for_maintenance(&peer),
        Err(Error::Unsupported)
    ));
    let mut reader = Vault::open(Local::open(&peer)?, PASSWORD, Some(pin))?;
    assert!(reader.checkpoint()? == pin);
    reader.verify()?;
    assert_eq!(reader.tags(ORIGINAL)?, [ARTIST]);
    let mut data = [0; MARKER.len()];
    assert_eq!(reader.read_at(ORIGINAL, 0, &mut data)?, data.len());
    assert_eq!(data, MARKER);

    assert!(matches!(reader.remove(ORIGINAL), Err(Error::ReadOnly)));
    assert!(reader.checkpoint()? == pin);
    assert_eq!(fs::read(path.join("head.llb"))?, head);
    reader.verify()
}
