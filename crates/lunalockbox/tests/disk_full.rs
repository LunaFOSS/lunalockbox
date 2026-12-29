//! Real ENOSPC on a private Linux tmpfs. Run with sh scripts/disk_full.sh.
#![cfg(all(target_os = "linux", feature = "local"))]

use lunalockbox::{CipherId, Error, Import, Result, Vault, store::Local};
use rustix::fs::statfs;
use std::{fs, io::Write, path::Path};
use tempfile::{tempdir_in, tempfile_in};

const PASSWORD: &[u8] = b"disposable disk full test";

type File<'a> = (&'a str, &'a str, &'a [u8]);

fn import(vault: &mut Vault<Local>, files: &[File<'_>]) -> Result<()> {
    vault.add_many(files.iter().map(|(path, tag, body)| Import {
        modified: None,
        path,
        tags: std::slice::from_ref(tag),
        size: body.len() as u64,
        open: || Ok(*body),
    }))
}

fn check(vault: &Vault<Local>, files: &[File<'_>]) -> Result<()> {
    vault.verify()?;
    assert_eq!(vault.files()?.len(), files.len());
    assert_eq!(vault.tag_counts("")?.len(), files.len());
    for (&(path, tag, body), entry) in files.iter().zip(vault.files()?) {
        assert_eq!(entry.path(), path);
        assert_eq!(entry.size(), body.len() as u64);
        assert_eq!(vault.tags(path)?, [tag]);
        let mut bytes = vec![0; body.len()];
        assert_eq!(vault.read_at(path, 0, &mut bytes)?, body.len());
        assert_eq!(bytes, body);
    }
    Ok(())
}

#[test]
#[ignore = "requires the private filesystem created by sh scripts/disk_full.sh"]
fn disk_full_during_batch_import() -> Result<()> {
    let disk = std::env::var_os("LLB_TEST_DISK").expect("run sh scripts/disk_full.sh");
    for cipher in [
        CipherId::XChaCha20Poly1305,
        CipherId::Aes256GcmSiv,
        CipherId::Cascade,
    ] {
        check_batch(Path::new(&disk), cipher)?;
    }
    Ok(())
}

fn check_batch(disk: &Path, cipher: CipherId) -> Result<()> {
    // Refuse anything except a fresh 64-block tmpfs, even if invoked by hand.
    let space = statfs(disk).unwrap();
    assert_eq!(space.f_type, 0x0102_1994); // TMPFS_MAGIC
    assert_eq!((space.f_blocks, space.f_bavail), (64, 64));
    assert!((4096..=65536).contains(&space.f_bsize));
    let block = space.f_bsize as usize;
    let large = vec![0x5a; block];
    let files: [File; 3] = [
        ("a/original", "kept", b"original data"),
        ("b/first", "first", b"first import"),
        ("b/second", "second", &large),
    ];

    // Each encrypted object occupies one block except the second chunk,
    // whose authentication overhead pushes it into a second block.
    for (free, staged, point) in [
        (0, 0, "first chunk"),
        (1, 1, "second chunk"),
        (2, 1, "partial second chunk"),
        (3, 2, "dictionary page"),
        (4, 3, "file page"),
        (5, 4, "head"),
    ] {
        let root = tempdir_in(disk)?;
        let path = root.path().join("vault");
        let mut writer = Vault::create_with_cipher(Local::create(&path)?, PASSWORD, cipher)?;
        import(&mut writer, &files[..1])?;
        let before = writer.checkpoint()?;
        let entries = fs::read_dir(&path)?.count();
        let mut filler = tempfile_in(disk)?;
        let available = statfs(disk).unwrap().f_bavail;
        assert!((free..=64).contains(&available));
        filler.write_all(&vec![0; (available - free) as usize * block])?;
        assert_eq!(statfs(disk).unwrap().f_bavail, free);

        assert!(
            matches!(import(&mut writer, &files[1..]), Err(Error::Unavailable)),
            "{point}"
        );
        // Before both chunks have been stored the import can roll back the
        // provisional tags. A failure while publishing closes the session.
        if staged < 2 {
            assert!(writer.checkpoint()? == before);
            check(&writer, &files[..1])?;
        } else {
            assert!(matches!(writer.checkpoint(), Err(Error::Closed)));
        }
        drop(writer);
        let names = fs::read_dir(&path)?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(names.len(), entries + staged, "{point}");
        assert!(
            names
                .iter()
                .all(|e| !e.file_name().as_encoded_bytes().starts_with(b".tmp-"))
        );

        // A short write releases its one partial block on staging cleanup.
        // Independently confirm the kernel error hidden by Error::Unavailable.
        if free == 2 {
            filler.write_all(&large)?;
        }
        assert_eq!(
            filler.write_all(b"x").unwrap_err().raw_os_error(),
            Some(rustix::io::Errno::NOSPC.raw_os_error())
        );
        let mut recovered = Vault::open(Local::open(&path)?, PASSWORD, Some(before))?;
        assert!(recovered.checkpoint()? == before);
        check(&recovered, &files[..1])?;

        drop(filler);
        import(&mut recovered, &files[1..])?;
        let after = recovered.checkpoint()?;
        assert_eq!(after.generation(), before.generation() + 1);
        drop(recovered);
        let reopened = Vault::open(Local::open(&path)?, PASSWORD, Some(before))?;
        assert!(reopened.checkpoint()? == after);
        check(&reopened, &files)?;
        println!("{cipher} verified recovery and retry after ENOSPC at {point}");
    }
    Ok(())
}
