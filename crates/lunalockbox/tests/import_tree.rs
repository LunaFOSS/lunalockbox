#![cfg(all(unix, feature = "local"))]

use std::fs;
use std::os::unix::fs::symlink;

use lunalockbox::{CipherId, Edit, Error, Import, Query, Result, TreeOptions, Vault, store::Local};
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
        row("missing", &["duplicate", "duplicate"]),
        row("child/x", &["bad\0tag"]),
    ] {
        let rows = [row("x", &["provisional"]), last];
        assert!(
            vault
                .import_tree_tagged_with(
                    &source,
                    "album",
                    rows,
                    TreeOptions {
                        strict: true,
                        ..Default::default()
                    }
                )
                .is_err()
        );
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
        modified: None,
        path,
        tags: &oversized,
        size: 0,
        open: || -> Result<std::io::Empty> { panic!("opened an oversized import") },
    }));
    assert!(matches!(too_large, Err(Error::TooLarge)));
    assert!(vault.checkpoint()? == before);
    vault.add_many(names.iter().map(|path| Import {
        modified: None,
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

#[test]
fn partial_rows_dry_runs_and_moves_keep_identity_and_exact_times() -> Result<()> {
    use lunalockbox::{Comparison, Filter, TagMode};
    use std::time::{Duration, UNIX_EPOCH};
    let root = tempdir()?;
    let dir = root.path().join("vault");
    let source = root.path().join("in");
    fs::create_dir_all(source.join(".cache"))?;
    fs::write(source.join(".cache/memo"), b"skip")?;
    fs::write(source.join("unlisted"), b"keep")?;
    let name = r"14:30\春.jpg";
    let time = UNIX_EPOCH - Duration::from_nanos(123_456_789);
    let file = fs::File::create(source.join(name))?;
    file.set_modified(time)?;
    drop(file);
    let mut vault = Vault::create(Local::create(&dir)?, PASSWORD)?;
    let checkpoint = vault.checkpoint()?;
    let label = "🌙".repeat(1024);
    let rows = || {
        [
            Ok((name.to_owned(), vec![label.clone(), label.clone()])),
            Ok(("missing".into(), vec!["later".into()])),
        ]
    };
    let mut opts = TreeOptions {
        exclude_hidden: true,
        dry_run: true,
        ..TreeOptions::default()
    };
    let preview = vault.import_tree_tagged_with(&source, "one", rows(), opts)?;
    assert_eq!(
        (
            preview.files,
            preview.unlisted,
            preview.missing,
            preview.duplicates_removed,
            preview.hidden
        ),
        (2, 1, 1, 1, 1)
    );
    assert!(vault.checkpoint()? == checkpoint && vault.tag_counts("")?.is_empty());
    assert_eq!(
        1,
        fs::read_dir(&dir)?
            .filter_map(|f| f.ok())
            .filter(|f| !f.file_name().as_encoded_bytes().starts_with(b"."))
            .count()
    );
    opts.dry_run = false;
    assert_eq!(
        vault.import_tree_tagged_with(&source, "one", rows(), opts)?,
        preview
    );
    assert!(vault.tags("one/unlisted")?.is_empty());
    let path = format!("one/{name}");
    let id = *vault.files()?[0].id();
    assert!(vault.tags(&path)? == [label.as_str()]);
    let update = || [Ok((name.to_owned(), vec!["blue sky".into()]))];
    let before = vault.checkpoint()?;
    let preview = vault.import_tags("one", update(), TagMode::Add, false, true)?;
    assert_eq!((preview.files, preview.unlisted), (1, 1));
    assert!(vault.checkpoint()? == before);
    let bad = [
        update().into_iter().next().unwrap(),
        Err(Error::Unavailable),
    ];
    assert!(
        vault
            .import_tags("one", bad, TagMode::Add, false, false)
            .is_err()
    );
    assert!(vault.checkpoint()? == before && vault.tag_counts("blue")?.is_empty());
    assert!(
        vault
            .import_tags("one", rows(), TagMode::Replace, true, false)
            .is_err()
    );
    assert!(vault.checkpoint()? == before);
    vault.import_tags("one", update(), TagMode::Add, true, false)?;
    assert_eq!(
        vault
            .import_tags("one", update(), TagMode::Add, true, false)?
            .files,
        0
    );
    vault.edit_many([Edit::MoveAndTag {
        path: &path,
        destination: "two/2.jpg",
        mode: TagMode::Remove,
        tags: &[&label],
    }])?;
    assert_eq!(vault.checkpoint()?.generation(), before.generation() + 2);
    let vault = Vault::open(Local::open(&dir)?, PASSWORD, Some(before))?;
    let query = Query::from_filter(Filter::All(&[
        Filter::Folder("two"),
        Filter::Tag("blue sky"),
        Filter::Modified(Comparison::Eq, time),
    ]))?;
    let picked = vault.select(&query)?;
    assert_eq!(picked.len(), 1);
    assert_eq!(picked.page(0, 1).next().unwrap().id(), &id);
    assert_eq!(vault.tags("two/2.jpg")?, ["blue sky"]);
    let output = root.path().join("out.jpg");
    vault.extract("two/2.jpg", &output)?;
    assert_eq!(fs::metadata(output)?.modified()?, time);
    vault.verify()
}

#[test]
fn listed_only_skips_unsupported_entries_without_following_links() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempdir()?;
    let source = tmp.path().join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("keep"), b"file")?;
    fs::write(source.join("bad\nname"), b"skip")?;
    fs::write(source.join(std::ffi::OsStr::from_bytes(&[0xff])), b"skip")?;
    symlink(tmp.path(), source.join("alias"))?;
    let mut vault = Vault::create(Local::create(tmp.path().join("vault"))?, PASSWORD)?;
    let options = TreeOptions {
        listed_only: true,
        ..Default::default()
    };
    let rows = || [Ok(("alias".into(), vec![])), Ok(("keep".into(), vec![]))];
    let report = vault.import_tree_tagged_with(&source, "", rows(), options)?;
    assert_eq!(
        (report.files, report.missing, report.unsupported),
        (1, 1, 3)
    );
    assert_eq!(vault.files()?[0].path(), "keep");
    fs::write(source.join("HEAD.llb"), [])?;
    assert!(
        vault
            .import_tree_tagged_with(&source, "new", rows(), options)
            .is_err()
    );
    Ok(())
}
