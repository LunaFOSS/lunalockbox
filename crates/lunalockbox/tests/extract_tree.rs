#![cfg(all(
    feature = "local",
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use lunalockbox::{
    Error, Import, Result, Vault,
    store::{HEAD, Local, Revision, Store},
};
use tempfile::tempdir;

const PASSWORD: &[u8] = b"disposable tree test password";

fn add(vault: &mut Vault<Local>, entries: &[(&str, &[u8])]) -> Result<()> {
    vault.add_many(entries.iter().map(|&(path, data)| Import {
        modified: None,
        path,
        tags: &[],
        size: data.len() as u64,
        open: move || Ok(data),
    }))
}

#[test]
fn whole_snapshot_and_exact_folder_selection_keep_private_paths() -> Result<()> {
    let root = tempdir()?;
    let mut vault = Vault::create(Local::create(root.path().join("vault"))?, PASSWORD)?;
    let empty = root.path().join("empty");
    assert_eq!(vault.extract_tree("", &empty)?, 0);
    assert_eq!(fs::read_dir(empty)?.count(), 0);
    let entries: &[(&str, &[u8])] = &[
        ("album/été/2", b"second"),
        ("album/été/1", b"first"),
        ("album/blank", b""),
        ("album2/other", b"sibling"),
        ("album.before", b"earlier sibling"),
        (".hidden", b"top level"),
    ];
    add(&mut vault, entries)?;
    let all = root.path().join("complete");
    assert_eq!(vault.extract_tree("", &all)?, entries.len());
    for &(path, contents) in entries {
        let output = all.join(path);
        assert_eq!(fs::read(&output)?, contents);
        assert_eq!(output.metadata()?.permissions().mode() & 0o777, 0o600);
    }
    for dir in [&all, &all.join("album"), &all.join("album/été")] {
        assert_eq!(dir.metadata()?.permissions().mode() & 0o777, 0o700);
    }
    let album = root.path().join("selected");
    assert_eq!(vault.extract_tree("album", &album)?, 3);
    assert_eq!(fs::read_dir(&album)?.count(), 2);
    assert_eq!(fs::read(album.join("été/2"))?, b"second");
    assert_eq!(fs::read(album.join("blank"))?, b"");
    let nested = root.path().join("nested");
    assert_eq!(vault.extract_tree("album/été", &nested)?, 2);
    assert_eq!(fs::read(nested.join("1"))?, b"first");
    let missing = root.path().join("missing");
    for prefix in ["alb", "album/blank", "unknown"] {
        assert!(matches!(
            vault.extract_tree(prefix, &missing),
            Err(Error::NotFound)
        ));
    }
    for prefix in ["album/", "/album", "album/..", "."] {
        assert!(matches!(
            vault.extract_tree(prefix, &missing),
            Err(Error::InvalidInput)
        ));
    }
    assert!(!missing.exists());
    Ok(())
}

#[test]
fn existing_targets_and_reserved_vault_paths_are_preserved() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut vault = Vault::create(Local::create(&dir)?, PASSWORD)?;
    let existing = root.path().join("existing");
    fs::create_dir(&existing)?;
    let file = root.path().join("file");
    fs::write(&file, b"original")?;
    let alias = root.path().join("alias");
    symlink(&dir, &alias)?;
    for dest in [&existing, &file, &alias] {
        assert!(matches!(vault.extract_tree("", dest), Err(Error::Conflict)));
    }
    assert_eq!(fs::read(file)?, b"original");
    assert!(alias.is_symlink());
    for dest in [dir.join("out"), alias.join("out"), root.path().join(HEAD)] {
        assert!(matches!(
            vault.extract_tree("", &dest),
            Err(Error::InvalidInput)
        ));
        assert!(!dest.exists());
    }

    for path in ["a/head.llb", "b/Head.LLB/nested"] {
        assert!(matches!(
            add(&mut vault, &[(path, b"x")]),
            Err(Error::InvalidInput)
        ));
    }
    assert!(vault.files()?.is_empty());
    Ok(())
}

#[test]
fn late_authentication_error_removes_deep_staging_and_earlier_files() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut vault = Vault::create(Local::create(&dir)?, PASSWORD)?;
    let deep = format!("z/{}tail", "level/".repeat(40));
    let data = vec![0x5a; 8192];
    add(
        &mut vault,
        &[("a/one", b"ok"), ("a/two", b""), (&deep, &data)],
    )?;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.metadata()?.len() > data.len() as u64 {
            let mut bytes = fs::read(entry.path())?;
            bytes[0] ^= 1;
            fs::write(entry.path(), bytes)?;
        }
    }
    let dest = root.path().join("out");
    assert!(matches!(
        vault.extract_tree("", &dest),
        Err(Error::Authentication)
    ));
    assert!(!dest.exists());
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

// The hook runs on the single content read, after staging has begun.
struct DuringRead<'a> {
    source: Local,
    action: &'a dyn Fn() -> Result<()>,
}

impl Store for DuringRead<'_> {
    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        self.source.head(limit)
    }

    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let bytes = self.source.read(name, limit)?;
        if bytes.len() > 8192 {
            (self.action)()?;
        }
        Ok(bytes)
    }
}

#[test]
fn publication_never_replaces_a_racing_destination_or_writes_into_a_new_vault() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut writer = Vault::create(Local::create(&dir)?, PASSWORD)?;
    add(
        &mut writer,
        &[("folder/one", b""), ("folder/two", &[1; 8192])],
    )?;
    drop(writer);
    let run = |dest: &Path, action: &dyn Fn() -> Result<()>| {
        let store = DuringRead {
            source: Local::open(&dir)?,
            action,
        };
        Vault::open(store, PASSWORD, None)?.extract_tree("", dest)
    };
    let dest = root.path().join("out");
    let race = || {
        assert!(!dest.exists());
        fs::create_dir(&dest)?;
        Ok(())
    };
    assert!(matches!(run(&dest, &race), Err(Error::Conflict)));
    assert_eq!(fs::read_dir(&dest)?.count(), 0);
    let marker = root.path().join(HEAD);
    let mark_vault = || {
        fs::write(&marker, b"vault")?;
        Ok(())
    };
    let other = dest.join("other");
    assert!(matches!(run(&other, &mark_vault), Err(Error::InvalidInput)));
    assert!(!other.exists());
    assert_eq!(fs::read_dir(&dest)?.count(), 0);
    assert_eq!(fs::read(marker)?, b"vault");
    assert_eq!(fs::read_dir(root.path())?.count(), 3);
    Ok(())
}

#[test]
fn an_incompatible_late_name_stops_before_the_first_chunk() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut writer = Vault::create(Local::create(&dir)?, PASSWORD)?;
    let too_long = "x".repeat(1024);
    let last = format!("z/last/{too_long}");
    let nested = format!("z/other/{too_long}/leaf");
    add(
        &mut writer,
        &[("a/first", &[1; 8192]), (&last, b"x"), (&nested, b"y")],
    )?;
    drop(writer);
    let store = DuringRead {
        source: Local::open(&dir)?,
        action: &|| panic!("read file contents before validating every output name"),
    };
    let reader = Vault::open(store, PASSWORD, None)?;
    for prefix in ["", "z/other"] {
        let output = root.path().join("out");
        assert!(matches!(
            reader.extract_tree(prefix, &output),
            Err(Error::Unsupported)
        ));
        assert!(!output.exists());
        assert_eq!(fs::read_dir(root.path())?.count(), 1);
    }
    Ok(())
}

#[test]
fn newly_linked_placeholder_never_receives_plaintext() -> Result<()> {
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let mut writer = Vault::create(Local::create(&dir)?, PASSWORD)?;
    add(&mut writer, &[("a", &[4; 8192]), ("z/late", b"private")])?;
    drop(writer);
    let external = root.path().join("extra-link");
    let hook = || {
        let staged = fs::read_dir(root.path())?
            .map(|item| item.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .as_encoded_bytes()
                    .starts_with(b".export-")
            })
            .unwrap();
        let last = staged.join("z/late");
        assert_eq!(last.metadata()?.len(), 0);
        fs::hard_link(last, &external)?;
        Ok(())
    };
    let store = DuringRead {
        source: Local::open(&dir)?,
        action: &hook,
    };
    let output = root.path().join("out");
    assert!(
        Vault::open(store, PASSWORD, None)?
            .extract_tree("", &output)
            .is_err()
    );
    assert!(!output.exists());
    assert!(fs::read(external)?.is_empty());
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    Ok(())
}

#[test]
fn exact_spelling_and_source_time_survive_export() -> Result<()> {
    let root = tempdir()?;
    let mut vault = Vault::create(Local::create(root.path().join("vault"))?, PASSWORD)?;
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let path = r"collection/写真/ IMG 14:32\1.jpg ";
    vault.add_many([Import {
        modified: Some(time),
        path,
        tags: &[],
        size: 4,
        open: || Ok(&b"data"[..]),
    }])?;
    let output = root.path().join("out");
    assert_eq!(vault.extract_tree("", &output)?, 1);
    let file = output.join(path);
    assert_eq!(fs::read(&file)?, b"data");
    assert_eq!(file.metadata()?.modified()?, time);
    Ok(())
}
