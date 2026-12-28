#![cfg(all(unix, feature = "local"))]

use std::fs;
use std::os::unix::fs::symlink;

use lunalockbox::{
    CipherId, Edit, Error, FormatVersion, Import, Query, Result, Vault, store::Local,
};
use rustix::fs::{CWD, Mode, mkfifoat};
use tempfile::tempdir;

const PASSWORD: &[u8] = b"disposable tree test";

#[test]
fn tree_import_is_one_snapshot_and_rejects_bad_sources_before_upload() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path().join("vault");
    let source = tmp.path().join("source");
    let nested = source.join("nested");
    fs::create_dir_all(&nested)?;
    let mut vault = Vault::create_with_cipher(Local::create(&dir)?, PASSWORD, CipherId::Cascade)?;
    let before = vault.checkpoint()?;
    let initial_objects = fs::read_dir(&dir)?.count();
    assert_eq!(vault.import_tree(&source, "", &[])?, 0);
    fs::write(source.join("z"), [])?;
    fs::write(nested.join("été"), b"regular file")?;
    let link = tmp.path().join("alias");
    symlink(&source, &link)?;
    assert!(vault.import_tree(link.join("nested"), "", &[]).is_err());
    for prefix in ["../bad", "a//b", "dir/head.llb"] {
        assert!(vault.import_tree(&source, prefix, &[]).is_err());
    }
    assert!(vault.import_tree(&dir, "", &[]).is_err());
    let bad = nested.join("bad");
    symlink(&dir, &bad)?;
    assert!(vault.import_tree(&source, "", &[]).is_err());
    fs::remove_file(&bad)?;
    mkfifoat(CWD, &bad, Mode::RUSR).unwrap();
    assert!(vault.import_tree(&source, "", &[]).is_err());
    fs::remove_file(&bad)?;
    assert_eq!(fs::read_dir(&dir)?.count(), initial_objects);
    assert!(vault.checkpoint()? == before);

    let tags = ["type:test", "draft"];
    assert_eq!(vault.import_tree(&source, "私/album", &tags)?, 2);
    let published = vault.checkpoint()?;
    assert_eq!(&published.to_hex()[..16], "0200000000000000");
    let objects = fs::read_dir(&dir)?.count();
    assert!(matches!(
        vault.import_tree(&source, "私/album", &tags),
        Err(Error::Conflict)
    ));
    assert_eq!(fs::read_dir(&dir)?.count(), objects);
    let vault = Vault::open(Local::open(&dir)?, PASSWORD, Some(before))?;
    assert!(vault.checkpoint()? == published);
    assert_eq!(vault.files()?[1].path(), "私/album/z");
    assert_eq!(vault.files()?[1].size(), 0);
    assert_eq!(vault.tag_counts("")?["type:test"], 2);
    let mut output = [0; 12];
    assert_eq!(vault.read_at("私/album/nested/été", 0, &mut output)?, 12);
    assert_eq!(&output, b"regular file");
    Ok(())
}

#[test]
fn per_file_tags_validate_the_whole_batch_and_allow_retry() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path().join("vault");
    let source = tmp.path().join("source");
    fs::create_dir_all(source.join("child"))?;
    fs::write(source.join("x"), b"first")?;
    fs::write(source.join("child/x"), b"second")?;
    let mut vault = Vault::create(Local::create(&dir)?, PASSWORD)?;
    let before = vault.checkpoint()?;
    let objects = fs::read_dir(&dir)?.count();
    let row = |path: &str, tags: &[&str]| {
        Ok((
            path.to_owned(),
            tags.iter().map(|s| s.to_string()).collect(),
        ))
    };
    for last in [
        Err(Error::Unavailable),
        row("x", &[]),
        row("../x", &[]),
        row("child/x", &["duplicate", "duplicate"]),
        row("child/x", &["bad\0tag"]),
    ] {
        let rows = [row("x", &["provisional"]), last];
        assert!(vault.import_tree_tagged(&source, "album", rows).is_err());
        assert!(vault.checkpoint()? == before);
        assert!(vault.files()?.is_empty());
        assert_eq!(fs::read_dir(&dir)?.count(), objects);
    }
    let rows = [row("child/x", &["nested"]), row("x", &[])];
    assert_eq!(vault.import_tree_tagged(&source, "album", rows)?, 2);
    let reopened = Vault::open(Local::open(&dir)?, PASSWORD, Some(before))?;
    assert_eq!(reopened.tags("album/child/x")?, ["nested"]);
    assert!(reopened.tags("album/x")?.is_empty());
    assert_eq!(reopened.tag_counts("")?.len(), 1);
    reopened.verify()
}

#[test]
fn literal_manifest_tags_survive_edits_and_reopen() -> Result<()> {
    let tmp = tempdir()?;
    let source = tmp.path().join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("sample.jpg"), b"example")?;
    let boundary = "é".repeat(128);
    let mut tags = [
        "example_(series)",
        " blue sky ",
        "blue sky",
        "-night",
        "OR",
        "x::y",
        ":)",
        "猫",
        "<=>|",
        "ext:pdf",
        r#"a"b\c"#,
        &boundary,
    ];
    tags.sort_unstable();
    for cipher in [
        CipherId::XChaCha20Poly1305,
        CipherId::Aes256GcmSiv,
        CipherId::Cascade,
    ] {
        let dir = tmp.path().join(cipher.to_string());
        let mut vault = Vault::create_with_cipher(Local::create(&dir)?, PASSWORD, cipher)?;
        assert_eq!(vault.format_version()?, FormatVersion::V2);
        let initial = vault.checkpoint()?;
        let row = (
            "sample.jpg".into(),
            tags.iter().map(|s| s.to_string()).collect(),
        );
        assert_eq!(vault.import_tree_tagged(&source, "", [Ok(row)])?, 1);
        assert_eq!(vault.tags("sample.jpg")?, tags);
        vault.add("other", &["blue sky"], 0, std::io::empty())?;
        vault.set_tags("other", &["-night", "blue sky"])?;
        let mark = vault.checkpoint()?;
        drop(vault);
        let vault = Vault::open(Local::open(&dir)?, PASSWORD, Some(initial))?;
        assert_eq!(vault.format_version()?, FormatVersion::V2);
        assert!(vault.checkpoint()? == mark);
        assert_eq!(vault.tags("sample.jpg")?, tags);
        assert_eq!(vault.tag_counts("blue ")?["blue sky"], 2);
        assert_eq!(vault.tag_counts(" ")?[" blue sky "], 1);
        let query =
            Query::parse(r#"(tag="example_(series)" | tag=":)") tag="a\"b\\c" tag="OR" -ext:pdf"#)?;
        assert_eq!(vault.search(&query)?.count(), 1);
        assert_eq!(
            vault
                .search(&Query::parse(r#"tag="blue sky" -tag=" blue sky ""#)?)?
                .count(),
            1
        );
        vault.verify()?;
    }
    Ok(())
}

#[test]
fn dictionary_shares_long_tags_and_oversized_tag_lists_fail_before_staging() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path().join("vault");
    let mut vault = Vault::create(Local::create(&dir)?, PASSWORD)?;
    let names: Vec<_> = (0..256).map(|n| n.to_string()).collect();
    let large: Vec<_> = (0..256).map(|n| format!("{n:0256}")).collect();
    let tags: Vec<_> = large.iter().map(String::as_str).collect();
    let oversized = vec!["x"; 65536];
    let before = vault.checkpoint()?;
    let too_large = vault.add_many(names.iter().map(|path| Import {
        path,
        tags: &oversized,
        size: 0,
        open: || -> Result<std::io::Empty> { panic!("opened an oversized import") },
    }));
    assert!(matches!(too_large, Err(Error::TooLarge)));
    assert!(vault.checkpoint()? == before);
    vault.add_many(names.iter().map(|path| Import {
        path,
        tags: &[],
        size: 0,
        open: || Ok(std::io::empty()),
    }))?;
    let before = vault.checkpoint()?;
    let too_large = vault.edit_many(names.iter().map(|path| Edit::SetTags {
        path,
        tags: &oversized,
    }));
    assert!(matches!(too_large, Err(Error::TooLarge)));
    assert!(vault.checkpoint()? == before);
    assert!(vault.tag_counts("")?.is_empty());
    vault.edit_many(names.iter().map(|path| Edit::SetTags { path, tags: &tags }))?;
    let reopened = Vault::open(Local::open(&dir)?, PASSWORD, Some(before))?;
    assert_eq!(reopened.tags("0")?, tags);
    assert!(reopened.tag_counts("")?.values().all(|&n| n == names.len()));
    Ok(())
}
