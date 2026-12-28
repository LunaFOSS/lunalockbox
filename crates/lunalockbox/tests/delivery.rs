//! Public storage adapters, read-only delivery and interrupted publication.
use lunalockbox::{
    CipherId, Edit, Error, Import, Query, Result, Vault,
    store::{HEAD, HEAD_LIMIT, Revision, Store, check_name},
};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

// A host can supply an immutable collection of ciphertext without implementing
// any write methods or depending on a specific transport.
#[derive(Clone, Copy)]
struct ReadOnly<'a>(&'a HashMap<String, Vec<u8>>);

impl Store for ReadOnly<'_> {
    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        check_name(name)?;
        let bytes = self.0.get(name).ok_or(Error::Unavailable)?;
        if bytes.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok(bytes.clone())
    }

    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        Ok((
            self.read(HEAD, limit.min(HEAD_LIMIT))?,
            Revision::read_only(),
        ))
    }
}

fn check_tagged_fixture(client: &Vault<impl Store>) -> Result<()> {
    assert_eq!(client.cipher()?, CipherId::XChaCha20Poly1305);
    let query = Query::parse("favorite place:Ísland -draft ext:txt")?;
    let mut hits = client.search(&query)?;
    let file = hits.next().expect("the tagged fixture must match");
    assert_eq!(file.path(), "notes/été.txt");
    assert!(hits.next().is_none());
    assert_eq!(client.tag_counts("place:")?["place:Ísland"], 1);
    let mut buf = [0; 32];
    let n = client.read_at(file.path(), 0, &mut buf)?;
    assert_eq!(&buf[..n], b"LunaLockbox v1\n\x00\xff");
    client.verify()
}

#[test]
fn read_only_host_opens_the_same_snapshot_and_rejects_every_mutation() -> Result<()> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1/tagged");
    let mut objects = HashMap::new();
    for entry in fs::read_dir(&fixture)? {
        let entry = entry?;
        objects.insert(
            entry.file_name().into_string().unwrap(),
            fs::read(entry.path())?,
        );
    }
    let before = objects.clone();
    let host = ReadOnly(&objects);
    assert!(matches!(
        host.read("../head.llb", HEAD_LIMIT),
        Err(Error::InvalidInput)
    ));
    let (head, revision) = host.head(HEAD_LIMIT)?;
    assert_eq!(head.len(), 152 + 32 + 2 * 36);
    assert!(matches!(host.head(head.len() - 1), Err(Error::TooLarge)));
    assert!(!revision.is_writable());
    assert!(matches!(
        host.create(&"a".repeat(64), b"data"),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(host.publish(None, &head), Err(Error::ReadOnly)));
    assert!(matches!(
        host.publish(Some(&revision), &head),
        Err(Error::ReadOnly)
    ));
    let password = b"public v1 test vector";
    assert!(matches!(
        Vault::create(host, password),
        Err(Error::ReadOnly)
    ));

    let mut client = Vault::open(host, password, None)?;
    let checkpoint = client.checkpoint()?;
    assert_eq!(client.files()?.len(), 1);
    assert!(matches!(
        client.change_password(password, b"replacement"),
        Err(Error::ReadOnly)
    ));
    let mut input = &b"x"[..];
    assert!(matches!(
        client.add("new", &[], 1, &mut input),
        Err(Error::ReadOnly)
    ));
    assert_eq!(input, b"x", "a read-only import must not consume input");
    let path = "notes/été.txt";
    assert!(matches!(
        client.set_tags(path, &["draft"]),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(client.rename(path, "new"), Err(Error::ReadOnly)));
    assert!(matches!(client.rename(path, path), Err(Error::ReadOnly)));
    assert!(matches!(client.remove(path), Err(Error::ReadOnly)));
    assert!(client.checkpoint()? == checkpoint);
    check_tagged_fixture(&client)?;
    drop(client);
    assert!(objects == before);

    #[cfg(all(unix, feature = "local"))]
    {
        let local = lunalockbox::store::Local::open(fixture)?;
        let disk = Vault::open(local, password, Some(checkpoint))?;
        assert!(disk.checkpoint()? == checkpoint);
        check_tagged_fixture(&disk)?;
    }
    Ok(())
}

#[derive(Default)]
struct Backend {
    head: RefCell<Vec<u8>>,
    data: RefCell<HashMap<String, Vec<u8>>>,
    reads: Cell<usize>,
    uploads: Cell<usize>,
    publications: Cell<usize>,
    fail_upload: Cell<usize>,
    lose_ack: Cell<bool>,
    lose_object_ack: Cell<bool>,
    next_revision: Cell<Option<Revision>>,
}

impl Store for &Backend {
    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        self.reads.set(self.reads.get() + 1);
        let objects = self.data.borrow();
        let value = objects.get(name).ok_or(Error::Unavailable)?;
        if value.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok(value.clone())
    }

    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        self.reads.set(self.reads.get() + 1);
        let value = self.head.borrow();
        if value.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok((value.clone(), Revision(Sha256::digest(&*value).to_vec())))
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.uploads.set(self.uploads.get() + 1);
        if self.uploads.get() == self.fail_upload.get() {
            return Err(Error::Unavailable);
        }
        let mut objects = self.data.borrow_mut();
        if objects.contains_key(name) {
            return Err(Error::Conflict);
        }
        objects.insert(name.to_owned(), bytes.to_vec());
        if self.lose_object_ack.replace(false) {
            return Err(Error::CommitUncertain);
        }
        Ok(())
    }

    fn publish(&self, expected: Option<&Revision>, bytes: &[u8]) -> Result<Revision> {
        if self.head.borrow().is_empty() != expected.is_none()
            || expected.is_some_and(|e| e.0 != Sha256::digest(&*self.head.borrow())[..])
        {
            return Err(Error::Conflict);
        }
        self.head.replace(bytes.to_vec());
        self.publications.set(self.publications.get() + 1);
        if self.lose_ack.replace(false) {
            return Err(Error::CommitUncertain);
        }
        Ok(self
            .next_revision
            .take()
            .unwrap_or_else(|| Revision(Sha256::digest(bytes).to_vec())))
    }
}

#[test]
fn owned_password_drops_after_the_head_before_page_downloads() -> Result<()> {
    struct Input<'a>(&'a Cell<usize>);
    impl AsRef<[u8]> for Input<'_> {
        fn as_ref(&self) -> &[u8] {
            b"disposable"
        }
    }
    impl Drop for Input<'_> {
        fn drop(&mut self) {
            assert_eq!(self.0.get(), 1);
        }
    }

    let store = Backend::default();
    let mut writer = Vault::create(&store, b"disposable")?;
    writer.add("test", &["tag"], 0, std::io::empty())?;
    drop(writer);
    store.reads.set(0);
    let reader = Vault::open(&store, Input(&store.reads), None)?;
    assert!(store.reads.get() > 1);
    assert_eq!(reader.tags("test")?, &["tag"]);
    Ok(())
}

const PASSWORD: &[u8] = b"disposable client test";

#[test]
fn private_fields_stay_on_the_client_for_every_cipher() -> Result<()> {
    let replacement = b"disposable replacement password";
    let path = "private-folder/confidential-image.png";
    let (folder, file) = path.split_once('/').unwrap();
    let tag = "artist:private-studio";
    let body = b"disposable plaintext file contents";
    let check = |bytes: &[u8]| {
        for field in [
            PASSWORD,
            replacement,
            folder.as_bytes(),
            file.as_bytes(),
            tag.as_bytes(),
            body,
        ] {
            assert!(!bytes.windows(field.len()).any(|part| part == field));
        }
    };
    for cipher in [
        CipherId::XChaCha20Poly1305,
        CipherId::Aes256GcmSiv,
        CipherId::Cascade,
    ] {
        let backend = Backend::default();
        let mut writer = Vault::create_with_cipher(&backend, PASSWORD, cipher)?;
        check(&backend.head.borrow());
        let pin = writer.checkpoint()?;
        // The store retains the first encrypted chunk even if its reply is lost.
        backend.lose_object_ack.set(true);
        let add = |v: &mut Vault<&Backend>| v.add(path, &[tag], body.len() as u64, &body[..]);
        let error = add(&mut writer).unwrap_err();
        assert!(matches!(error, Error::CommitUncertain));
        assert_eq!(backend.data.borrow().len(), 1);
        let stranded = backend.data.borrow().values().next().unwrap().clone();
        check(format!("{error} {error:?}").as_bytes());
        drop(writer);
        let mut writer = Vault::open(&backend, PASSWORD, Some(pin))?;
        add(&mut writer)?;
        check(&backend.head.borrow());
        writer.change_password(PASSWORD, replacement)?;
        check(&backend.head.borrow());
        drop(writer);
        for (name, bytes) in backend.data.borrow().iter() {
            check_name(name)?;
            assert_ne!(name, HEAD);
            check(bytes);
        }

        let reader = Vault::open(&backend, replacement, Some(pin))?;
        let traffic = || backend.reads.get() + backend.uploads.get() + backend.publications.get();
        let before = traffic();
        assert_eq!(reader.search(&Query::parse(tag)?)?.count(), 1);
        assert_eq!(reader.tags(path)?, [tag]);
        assert_eq!(reader.tag_counts("artist:")?[tag], 1);
        assert_eq!(traffic(), before);
        let mut out = [0; 64];
        let n = reader.read_at(path, 0, &mut out)?;
        assert_eq!(&out[..n], body);

        // Even the same plaintext, length, vault and chunk index do not make
        // the abandoned upload a valid chunk for the new file identity.
        let mut objects = backend.data.borrow_mut();
        let live = objects
            .values_mut()
            .find(|data| data.len() == stranded.len() && **data != stranded)
            .expect("a separate live chunk");
        *live = stranded;
        drop(objects);
        assert!(matches!(
            reader.read_at(path, 0, &mut out),
            Err(Error::Authentication)
        ));
        assert_eq!(out, [0; 64]);
    }
    Ok(())
}

#[test]
fn lost_password_or_edit_reply_closes_session_and_can_be_reconciled() -> Result<()> {
    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    writer.add("first", &[], 1, &b"x"[..])?;
    let original = writer.checkpoint()?;
    let replacement = b"disposable replacement";
    backend.lose_ack.set(true);
    assert!(matches!(
        writer.change_password(PASSWORD, replacement),
        Err(Error::CommitUncertain)
    ));
    assert!(matches!(writer.files(), Err(Error::Closed)));

    let mut reopened = Vault::open(&backend, replacement, Some(original))?;
    reopened.set_tags("first", &["temporary"])?;
    let previous = reopened.checkpoint()?;
    backend.lose_ack.set(true);
    assert!(matches!(
        reopened.remove("first"),
        Err(Error::CommitUncertain)
    ));
    assert!(matches!(reopened.files(), Err(Error::Closed)));
    let confirmed = Vault::open(&backend, replacement, Some(previous))?;
    assert_eq!(
        confirmed.checkpoint()?.generation(),
        previous.generation() + 1
    );
    assert!(confirmed.files()?.is_empty());
    confirmed.verify()
}

fn batch_file<'a>(path: &'a str) -> Import<'a, impl FnOnce() -> Result<&'a [u8]>> {
    Import {
        path,
        tags: &["draft"],
        size: path.len() as u64,
        open: move || Ok(path.as_bytes()),
    }
}

fn rename<'a>(path: &'a str, destination: &'a str) -> Edit<'a> {
    Edit::Rename { path, destination }
}

#[test]
fn batch_swaps_and_mixed_edits_publish_only_one_head() -> Result<()> {
    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    let paths = ["c", "a", "d", "b"];
    let opened = &RefCell::new(Vec::new());
    writer.add_many(paths.map(|path| Import {
        path,
        tags: &["draft"],
        size: 1,
        open: move || {
            opened.borrow_mut().push(path);
            Ok(path.as_bytes())
        },
    }))?;
    assert_eq!(*opened.borrow(), paths);
    assert_eq!(backend.publications.get(), 2);
    let before = writer.checkpoint()?;
    let uploads = backend.uploads.get();
    assert_eq!(uploads, paths.len() + 2);
    writer.edit_many([
        rename("a", "b"),
        Edit::Remove { path: "d" },
        Edit::SetTags {
            path: "c",
            tags: &["final"],
        },
        rename("b", "a"),
    ])?;
    assert_eq!(backend.publications.get(), 3);
    // Only the dictionary and file page change. The swapped payloads stay put.
    assert_eq!(backend.uploads.get(), uploads + 2);
    assert_eq!(backend.reads.get(), 0);
    let reopened = Vault::open(&backend, PASSWORD, Some(before))?;
    assert_eq!(reopened.files()?.len(), 3);
    assert_eq!(reopened.tags("c")?, ["final"]);
    for (path, content) in [("a", b'b'), ("b", b'a'), ("c", b'c')] {
        let mut buf = [0];
        assert_eq!(reopened.read_at(path, 0, &mut buf)?, 1);
        assert_eq!(buf, [content]);
    }
    Ok(())
}

#[test]
fn removals_preserve_original_positions_for_moves_and_tag_edits() -> Result<()> {
    let backend = Backend::default();
    let mut vault = Vault::create(&backend, PASSWORD)?;
    vault.add_many(["a", "b", "c", "d", "e", "f"].map(batch_file))?;
    vault.edit_many([
        Edit::Remove { path: "a" },
        rename("f", "c"),
        Edit::Remove { path: "c" },
        Edit::AddTags {
            path: "e",
            tags: &["kept"],
        },
        Edit::Remove { path: "d" },
    ])?;
    let reopened = Vault::open(&backend, PASSWORD, Some(vault.checkpoint()?))?;
    for session in [&vault, &reopened] {
        assert!(
            session
                .files()?
                .iter()
                .map(|e| e.path())
                .eq(["b", "c", "e"])
        );
        assert_eq!(
            session
                .search(&Query::parse("kept")?)?
                .next()
                .unwrap()
                .path(),
            "e"
        );
        let mut content = [0; 1];
        assert_eq!(session.read_at("c", 0, &mut content)?, 1);
        assert_eq!(content, *b"f");
    }
    Ok(())
}

#[test]
fn batch_tag_changes_preserve_unrelated_tags_and_respect_limits() -> Result<()> {
    let backend = Backend::default();
    let mut vault = Vault::create(&backend, PASSWORD)?;
    vault.add_many(["a", "b"].map(batch_file))?;
    vault.edit_many([
        Edit::AddTags {
            path: "a",
            tags: &["extra", "draft"],
        },
        Edit::RemoveTags {
            path: "b",
            tags: &["draft"],
        },
    ])?;
    assert_eq!(vault.tags("a")?, ["draft", "extra"]);
    assert!(vault.tags("b")?.is_empty());
    let before = vault.checkpoint()?;
    vault.edit_many([
        Edit::AddTags {
            path: "a",
            tags: &["extra"],
        },
        Edit::RemoveTags {
            path: "b",
            tags: &["missing"],
        },
    ])?;
    let tags: Vec<_> = (0..u16::MAX).map(|n| format!("{n:05}")).collect();
    let refs: Vec<_> = tags.iter().map(String::as_str).collect();
    assert!(matches!(
        vault.edit_many([Edit::AddTags {
            path: "a",
            tags: &refs
        }]),
        Err(Error::TooLarge)
    ));
    assert!(matches!(
        vault.edit_many([Edit::RemoveTags {
            path: "a",
            tags: &vec!["x"; u16::MAX as usize + 1]
        }]),
        Err(Error::TooLarge)
    ));
    assert!(matches!(
        vault.edit_many([Edit::RemoveTags {
            path: "a",
            tags: &[""]
        }]),
        Err(Error::InvalidInput)
    ));
    assert!(vault.checkpoint()? == before);
    assert_eq!(vault.tag_counts("")?.len(), 2);
    assert_eq!(vault.tags("a")?, ["draft", "extra"]);
    // This single row is slightly larger than the target file page size.
    // All provisional IDs from the failed edit must have been rolled back.
    vault.set_tags("a", &refs)?;
    let reopened = Vault::open(&backend, PASSWORD, Some(before))?;
    assert!(reopened.tags("a")? == refs);
    assert_eq!(reopened.tag_counts("")?.len(), refs.len());
    reopened.verify()?;
    Ok(())
}

#[test]
fn batch_preflight_and_no_ops_leave_the_snapshot_untouched() -> Result<()> {
    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    writer.add_many(["a", "b"].map(batch_file))?;
    let before = writer.checkpoint()?;
    let uploads = backend.uploads.get();
    for paths in [["c", "c"], ["c", "c/child"], ["c", "a"]] {
        let imports = paths.map(|path| Import {
            path,
            tags: &[],
            size: 1,
            open: || -> Result<std::io::Empty> { panic!("opened before preflight") },
        });
        assert!(matches!(writer.add_many(imports), Err(Error::Conflict)));
    }
    for other in [
        Edit::Remove { path: "a" },
        rename("b", "c"),
        rename("b", "c/child"),
    ] {
        assert!(matches!(
            writer.edit_many([rename("a", "c"), other]),
            Err(Error::Conflict)
        ));
    }
    // Even a redundant first edit reserves its source path.
    assert!(matches!(
        writer.edit_many([rename("a", "a"), Edit::Remove { path: "a" }]),
        Err(Error::Conflict)
    ));
    writer.add_many([].map(batch_file))?;
    writer.edit_many([])?;
    writer.edit_many([
        rename("a", "a"),
        Edit::SetTags {
            path: "b",
            tags: &["draft"],
        },
    ])?;
    assert!(writer.checkpoint()? == before);
    assert_eq!(backend.uploads.get(), uploads);
    assert_eq!(backend.publications.get(), 2);
    Ok(())
}

#[test]
fn caller_panics_cannot_publish_provisional_dictionary_entries() -> Result<()> {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    writer.add("a", &["original"], 0, &[][..])?;
    let before = writer.checkpoint()?;
    let uploads = backend.uploads.get();
    let import = Import {
        path: "b",
        tags: &["provisional"],
        size: 0,
        open: || -> Result<std::io::Empty> { panic!("caller opener failed") },
    };
    assert!(catch_unwind(AssertUnwindSafe(|| writer.add_many([import]))).is_err());
    assert!(matches!(writer.files(), Err(Error::Closed)));

    let mut writer = Vault::open(&backend, PASSWORD, Some(before))?;
    let edits = std::iter::once(Edit::SetTags {
        path: "a",
        tags: &["provisional"],
    })
    .chain(std::iter::once_with(|| panic!("caller iterator failed")));
    assert!(catch_unwind(AssertUnwindSafe(|| writer.edit_many(edits))).is_err());
    assert!(matches!(writer.files(), Err(Error::Closed)));
    assert_eq!(backend.uploads.get(), uploads);
    let reader = Vault::open(&backend, PASSWORD, Some(before))?;
    assert!(reader.checkpoint()? == before);
    assert_eq!(reader.tags("a")?, ["original"]);
    Ok(())
}

#[test]
fn interrupted_batch_and_lost_head_reply_recover_whole_snapshots() -> Result<()> {
    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    let before = writer.checkpoint()?;
    let batch = || ["a", "b", "c"].map(batch_file);
    // Stage the first file, then fail while uploading the second.
    backend.fail_upload.set(backend.uploads.get() + 2);
    assert!(matches!(writer.add_many(batch()), Err(Error::Unavailable)));
    assert_eq!(backend.publications.get(), 1);
    let mut writer = Vault::open(&backend, PASSWORD, Some(before))?;
    assert!(writer.checkpoint()? == before);
    assert!(writer.files()?.is_empty());

    backend.lose_ack.set(true);
    assert!(matches!(
        writer.add_many(batch()),
        Err(Error::CommitUncertain)
    ));
    assert!(matches!(writer.files(), Err(Error::Closed)));
    assert_eq!(backend.publications.get(), 2);
    let reopened = Vault::open(&backend, PASSWORD, Some(before))?;
    assert_eq!(reopened.files()?.len(), 3);
    reopened.verify()
}

#[test]
fn invalid_headers_and_password_lengths_do_not_start_chunk_reads() -> Result<()> {
    let backend = Backend::default();
    for invalid in [&b""[..], &[42; 4097]] {
        assert!(matches!(
            Vault::create(&backend, invalid),
            Err(Error::InvalidInput)
        ));
    }
    assert_eq!(backend.uploads.get(), 0);
    assert_eq!(HEAD_LIMIT, 184 + 8192 + 65536 * 36);
    backend.head.replace(vec![0; 7]);
    assert!(matches!(
        Vault::open(&backend, PASSWORD, None),
        Err(Error::Corrupt)
    ));
    backend.head.replace(vec![0; 152]);
    assert!(matches!(
        Vault::open(&backend, PASSWORD, None),
        Err(Error::Unsupported)
    ));
    backend.head.replace(vec![0; HEAD_LIMIT + 1]);
    assert!(matches!(
        Vault::open(&backend, PASSWORD, None),
        Err(Error::TooLarge)
    ));
    assert_eq!(backend.reads.get(), 3);
    for prefix in [
        b"LLBOY\0\x01\x01", // Wrong magic
        b"LLBOX\0\x00\x01", // Invalid version
        b"LLBOX\0\x03\x01", // Unknown version
        b"LLBOX\0\x01\x00", // Invalid cipher
        b"LLBOX\0\x01\x04", // Unknown cipher
    ] {
        let mut head = vec![0; 184];
        head[..8].copy_from_slice(prefix);
        backend.head.replace(head);
        assert!(matches!(
            Vault::open(&backend, PASSWORD, None),
            Err(Error::Unsupported)
        ));
    }
    assert_eq!(backend.reads.get(), 8);
    Ok(())
}

#[test]
fn changing_a_supported_version_cannot_change_dictionary_rules() -> Result<()> {
    use lunalockbox::FormatVersion::{V1, V2};
    for (format, other) in [(V1, V2), (V2, V1)] {
        let backend = Backend::default();
        let mut vault = Vault::create_with_format(&backend, PASSWORD, CipherId::default(), format)?;
        vault.add("file", &["initial"], 0, std::io::empty())?;
        vault.set_tags("file", &[])?;
        let update = vault.set_tags("file", &["blue sky"]);
        if format == V1 {
            assert!(matches!(update, Err(Error::InvalidInput)));
        } else {
            update?;
        }
        drop(vault);
        backend.head.borrow_mut()[6] = other as u8;
        assert!(matches!(
            Vault::open(&backend, PASSWORD, None),
            Err(Error::Authentication)
        ));
    }
    Ok(())
}

#[test]
fn invalid_and_redundant_edits_never_stage_or_publish() -> Result<()> {
    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    assert_eq!(writer.cipher()?, CipherId::XChaCha20Poly1305);
    writer.add("file", &["b", "a"], 0, &[][..])?;
    let initial = writer.checkpoint()?;
    let uploads = backend.uploads.get();
    writer.rename("file", "file")?;
    writer.set_tags("file", &["a", "b"])?;
    assert!(matches!(
        writer.set_tags("file", &["a", "a"]),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        writer.set_tags("file", &vec!["tag"; u16::MAX as usize + 1]),
        Err(Error::TooLarge)
    ));
    let mut source = &b"abc"[..];
    for path in ["file", "file/child"] {
        assert!(matches!(
            writer.add(path, &[], 3, &mut source),
            Err(Error::Conflict)
        ));
    }
    assert_eq!(source, b"abc");
    assert_eq!(backend.uploads.get(), uploads);
    assert!(writer.checkpoint()? == initial);

    backend.lose_object_ack.set(true);
    assert!(matches!(
        writer.add("another", &[], 3, source),
        Err(Error::CommitUncertain)
    ));
    assert!(matches!(writer.files(), Err(Error::Closed)));
    let reopened = Vault::open(&backend, PASSWORD, Some(initial))?;
    assert!(reopened.checkpoint()? == initial);
    assert_eq!(reopened.files()?.len(), 1);
    Ok(())
}

#[test]
fn an_invalid_success_token_requires_reopening_after_a_write() -> Result<()> {
    let backend = Backend::default();
    let mut client = Vault::create(&backend, PASSWORD)?;
    for (index, name) in ["first", "second"].iter().enumerate() {
        let before = client.checkpoint()?;
        let token = if index == 0 {
            Revision::read_only()
        } else {
            (&backend).head(HEAD_LIMIT)?.1
        };
        backend.next_revision.set(Some(token));
        assert!(matches!(
            client.add(name, &[], 0, &[][..]),
            Err(Error::CommitUncertain)
        ));
        assert!(matches!(client.verify(), Err(Error::Closed)));
        client = Vault::open(&backend, PASSWORD, Some(before))?;
        assert_eq!(client.files()?.len(), index + 1);
    }
    Ok(())
}

#[test]
fn continuity_checks_need_only_the_head_and_current_pages() -> Result<()> {
    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    let start = writer.checkpoint()?;
    writer.add("x", &[], 0, &[][..])?;
    assert_eq!(backend.uploads.get(), 1);
    let second = writer.checkpoint()?;
    for i in 0..255 {
        writer.set_tags("x", &[if i % 2 == 0 { "a" } else { "b" }])?;
    }
    let latest = writer.checkpoint()?;
    assert!(Vault::open(&backend, PASSWORD, Some(start))?.checkpoint()? == latest);
    assert_eq!(backend.reads.get(), 3);
    let uploads = backend.uploads.get();
    assert!(uploads > 2);
    assert_eq!(backend.head.borrow().len(), 152 + 8192 + 2 * 36);
    writer.remove("x")?;
    assert_eq!(backend.uploads.get(), uploads);
    assert_eq!(backend.head.borrow().len(), 152 + 8192);
    assert!(matches!(
        Vault::open(&backend, PASSWORD, Some(start)),
        Err(Error::TooLarge)
    ));
    Vault::open(&backend, PASSWORD, Some(second))?;
    assert_eq!(backend.reads.get(), 5);
    Ok(())
}

#[test]
fn one_tag_edit_replaces_one_leaf_and_rejects_stale_or_damaged_pages() -> Result<()> {
    let backend = Backend::default();
    let mut writer = Vault::create(&backend, PASSWORD)?;
    let paths: Vec<_> = (0..12_000).map(|n| format!("{n:05}")).collect();
    writer.add_many(paths.iter().map(|path| Import {
        path,
        tags: if path == "00000" { &["one"] } else { &["many"] },
        size: 0,
        open: || Ok(std::io::empty()),
    }))?;
    // Zero-byte files leave only the dictionary and several file pages.
    let old = backend.data.borrow().clone();
    assert!(old.len() >= 3);
    for (name, bytes) in &old {
        assert_eq!(name, &hex::encode(Sha256::digest(bytes)));
    }
    writer.set_tags("11999", &["one"])?;
    assert_eq!(backend.uploads.get(), old.len() + 1);
    let pin = writer.checkpoint()?;
    let reader = Vault::open(&backend, PASSWORD, Some(pin))?;
    assert_eq!(backend.reads.get(), 1 + old.len());
    assert_eq!(reader.tag_counts("")?["one"], 2);
    let name = backend
        .data
        .borrow()
        .keys()
        .find(|n| !old.contains_key(*n))
        .unwrap()
        .clone();
    let current = backend.data.borrow_mut().remove(&name).unwrap();
    assert_eq!(name, hex::encode(Sha256::digest(&current)));
    assert!(matches!(reader.verify(), Err(Error::Unavailable)));

    // A previous, authentic page of the same size must fail under this head.
    let stale = old.values().find(|v| v.len() == current.len()).unwrap();
    backend
        .data
        .borrow_mut()
        .insert(name.clone(), stale.clone());
    assert!(matches!(reader.verify(), Err(Error::Corrupt)));
    assert!(matches!(
        Vault::open(&backend, PASSWORD, Some(pin)),
        Err(Error::Corrupt)
    ));
    backend.data.borrow_mut().get_mut(&name).unwrap().pop();
    assert!(matches!(reader.verify(), Err(Error::Corrupt)));
    backend
        .data
        .borrow_mut()
        .get_mut(&name)
        .unwrap()
        .extend([0; 2]);
    assert!(matches!(reader.verify(), Err(Error::TooLarge)));
    backend.data.borrow_mut().insert(name, current);
    reader.verify()?;

    let (dictionary, _) = old.iter().min_by_key(|(_, bytes)| bytes.len()).unwrap();
    backend.data.borrow_mut().get_mut(dictionary).unwrap()[0] ^= 1;
    assert!(matches!(reader.verify(), Err(Error::Corrupt)));
    assert!(matches!(
        Vault::open(&backend, PASSWORD, Some(pin)),
        Err(Error::Corrupt)
    ));
    Ok(())
}

#[test]
fn a_single_threaded_provider_can_read_large_files() -> Result<()> {
    let backend = Backend::default();
    assert!((&backend).parallel_reader().is_none());
    let mut vault = Vault::create_with_cipher(&backend, PASSWORD, CipherId::Aes256GcmSiv)?;
    let data = vec![42; 4 * 1024 * 1024];
    vault.add("large", &[], data.len() as u64, data.as_slice())?;
    let before = backend.reads.get();
    let mut output = vec![0; data.len()];
    assert_eq!(vault.read_at("large", 0, &mut output)?, data.len());
    assert!(output == data);
    vault.verify()?;
    assert_eq!(backend.reads.get() - before, 9);
    Ok(())
}

#[test]
fn range_reads_obey_chunk_boundaries_and_clear_output_on_incomplete_reads() -> Result<()> {
    for (cipher, id, head_len, overhead) in [
        (CipherId::XChaCha20Poly1305, 1, 152, 40),
        (CipherId::Aes256GcmSiv, 2, 152, 40),
        (CipherId::Cascade, 3, 184, 56),
    ] {
        check_range_reads(cipher, id, head_len, overhead)?;
    }
    Ok(())
}

fn check_range_reads(cipher: CipherId, id: u8, head_len: usize, overhead: usize) -> Result<()> {
    const CHUNK: usize = 1024 * 1024;
    let backend = Backend::default();
    let mut writer = Vault::create_with_cipher(&backend, PASSWORD, cipher)?;
    let start = writer.checkpoint()?;
    assert_eq!(writer.cipher()?, cipher);
    assert!(backend.data.borrow().is_empty());
    assert_eq!(backend.head.borrow().len(), head_len);
    let mut bytes = vec![0x51; CHUNK * 2];
    bytes[CHUNK..].fill(0x26);
    writer.add("data", &["draft"], bytes.len() as u64, &bytes[..])?;
    writer.set_tags("data", &["archive", "place:Ísland"])?;
    let latest = writer.checkpoint()?;
    drop(writer);

    let head = backend.head.borrow();
    assert_eq!(head.len(), head_len + 64 + 2 * 36);
    assert_eq!(&latest.to_hex()[16..], hex::encode(Sha256::digest(&*head)));
    assert_eq!(&head[..6], b"LLBOX\0");
    assert_eq!(&head[6..8], &[2, id]);
    drop(head);
    let reader = Vault::open(&backend, PASSWORD, Some(start))?;
    assert_eq!(reader.cipher()?, cipher);
    assert!(reader.checkpoint()? == latest);
    let query = Query::parse("place:Ísland archive -draft size:2MiB")?;
    assert_eq!(reader.search(&query)?.count(), 1);
    assert_eq!(reader.files()?[0].path(), "data");
    for offset in [
        0,
        CHUNK - 1,
        CHUNK,
        bytes.len() - 1,
        bytes.len(),
        usize::MAX,
    ] {
        let mut out = [0; 16];
        let n = reader.read_at("data", offset as u64, &mut out)?;
        let expected = bytes.get(offset..).unwrap_or_default();
        assert_eq!(n, expected.len().min(out.len()));
        assert_eq!(&out[..n], &expected[..n]);
    }
    let mut chunks: Vec<_> = backend
        .data
        .borrow()
        .iter()
        .filter(|(_, v)| v.len() > CHUNK)
        .map(|(name, v)| (name.clone(), v.clone()))
        .collect();
    assert_eq!(chunks.len(), 2);
    assert!(
        chunks
            .iter()
            .all(|(_, data)| data.len() == CHUNK + overhead)
    );
    let (name, original) = chunks.pop().unwrap();
    let other = chunks.pop().unwrap().1;
    let mut damaged = original.clone();
    damaged[0] ^= 1;
    let mut extended = original.clone();
    extended.push(0);
    let mut out = vec![0x77; bytes.len()];
    for replacement in [damaged, other, original[..CHUNK].to_vec(), extended] {
        backend.data.borrow_mut().insert(name.clone(), replacement);
        out.fill(0x77);
        assert!(reader.read_at("data", 0, &mut out).is_err());
        assert!(out.iter().all(|&b| b == 0));
    }
    Ok(())
}

#[test]
fn broken_upload_never_publishes_a_partial_snapshot() -> Result<()> {
    let backend = Backend::default();
    let mut client = Vault::create(&backend, PASSWORD)?;
    let original = client.checkpoint()?;
    let head = backend.head.borrow().clone();
    let data = vec![42; 1024 * 1024 + 1];
    // Fail each chunk, then each page, before the head could be published.
    for offset in 1..=4 {
        backend.fail_upload.set(backend.uploads.get() + offset);
        assert!(matches!(
            client.add("a", &["tag"], data.len() as u64, data.as_slice()),
            Err(Error::Unavailable)
        ));
        assert_eq!(*backend.head.borrow(), head);
        client = Vault::open(&backend, PASSWORD, Some(original))?;
        assert!(client.files()?.is_empty());
    }
    assert!(client.add("a", &[], 2, &b"x"[..]).is_err());
    assert!(client.add("a", &[], 1, &b"xx"[..]).is_err());
    assert!(client.checkpoint()? == original);
    Ok(())
}

#[test]
fn search_stays_local_and_ambiguous_publication_requires_reopen() -> Result<()> {
    let backend = Backend::default();
    let mut client = Vault::create(&backend, PASSWORD)?;
    client.add("file", &["new"], 1, &b"a"[..])?;
    let first = client.checkpoint()?;
    let n = backend.reads.get();
    assert_eq!(client.search(&Query::parse("new -old")?)?.count(), 1);
    assert_eq!(client.tag_counts("")?["new"], 1);
    assert_eq!(n, backend.reads.get());
    backend.lose_ack.set(true);
    assert!(matches!(
        client.set_tags("file", &["old"]),
        Err(Error::CommitUncertain)
    ));
    assert!(matches!(client.remove("file"), Err(Error::Closed)));
    let mut dst = [42];
    assert!(matches!(
        client.read_at("file", 0, &mut dst),
        Err(Error::Closed)
    ));
    assert_eq!(dst, [0]);
    let reopened = Vault::open(&backend, PASSWORD, Some(first))?;
    assert_eq!(reopened.tags("file")?, ["old"]);
    Ok(())
}

#[test]
fn old_or_mixed_snapshots_never_replace_an_invalid_current_catalog() -> Result<()> {
    let backend = Backend::default();
    let mut client = Vault::create(&backend, PASSWORD)?;
    let base = backend.head.borrow().clone();
    client.add("a", &["first"], 0, &[][..])?;
    let checkpoint = client.checkpoint()?;
    // Simulate a storage service with two valid but incompatible histories.
    backend.head.replace(base);
    let reads = backend.reads.get();
    assert!(matches!(
        Vault::open(&backend, PASSWORD, Some(checkpoint)),
        Err(Error::History)
    ));
    let mut fork = Vault::open(&backend, PASSWORD, None)?;
    fork.add("b", &[], 0, &[][..])?;
    // Neither the same generation on a fork nor its successor can use this pin.
    assert!(matches!(
        Vault::open(&backend, PASSWORD, Some(checkpoint)),
        Err(Error::History)
    ));
    assert_eq!(backend.reads.get() - reads, 3);
    fork.set_tags("b", &["second"])?;
    assert!(matches!(
        Vault::open(&backend, PASSWORD, Some(checkpoint)),
        Err(Error::History)
    ));
    assert_eq!(backend.reads.get() - reads, 4);
    let head = backend.head.borrow().clone();
    for offset in [24, 96, 104, head.len() - 1] {
        let mut damaged = head.clone();
        damaged[offset] ^= 1;
        backend.head.replace(damaged.clone());
        assert!(matches!(
            Vault::open(&backend, PASSWORD, Some(checkpoint)),
            Err(Error::Authentication)
        ));
        assert_eq!(*backend.head.borrow(), damaged);
    }
    Ok(())
}

#[test]
fn cipher_identifiers_are_authenticated_and_lengths_are_exact() -> Result<()> {
    let backend = Backend::default();
    Vault::create(&backend, PASSWORD)?;
    // A valid identifier with the same size must still authenticate. Never
    // retry the password under another cipher if the selected one fails.
    backend.head.borrow_mut()[7] = CipherId::Aes256GcmSiv as u8;
    assert!(matches!(
        Vault::open(&backend, PASSWORD, None),
        Err(Error::Authentication)
    ));
    backend.head.borrow_mut()[7] = CipherId::Cascade as u8;
    assert!(matches!(
        Vault::open(&backend, PASSWORD, None),
        Err(Error::Corrupt)
    ));
    backend.head.borrow_mut().resize(HEAD_LIMIT, 0);
    backend.head.borrow_mut()[7] = CipherId::XChaCha20Poly1305 as u8;
    assert!(matches!(
        Vault::open(&backend, PASSWORD, None),
        Err(Error::TooLarge)
    ));
    assert_eq!(backend.reads.get(), 3);
    Ok(())
}
