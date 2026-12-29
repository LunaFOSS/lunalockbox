//! End the writing process at known storage boundaries, without running Drop.
//! This exercises process interruption on the test filesystem, not power loss.
#![cfg(all(unix, feature = "local"))]

use lunalockbox::{
    Import, Result, Vault,
    store::{Local, Revision, Store},
};
use std::{
    cell::Cell,
    process::{self, Command},
};
use tempfile::tempdir;

const PASSWORD: &[u8] = b"disposable interruption test";
const POINT: &str = "LUNALOCKBOX_TEST_STOP";
const BODY: &[u8] = b"new file content";
const EXIT: i32 = 73;

struct Writer(Local, String, Cell<usize>);

impl Store for Writer {
    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        self.0.head(limit)
    }

    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        self.0.read(name, limit)
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.0.create(name, bytes)?;
        // Two one-chunk files, followed by the dictionary page and file page.
        self.2.set(self.2.get() + 1);
        if matches!((self.1.as_str(), self.2.get()), ("chunk", 1) | ("page", 3)) {
            process::exit(EXIT);
        }
        Ok(())
    }

    fn publish(&self, expected: Option<&Revision>, bytes: &[u8]) -> Result<Revision> {
        if self.1 == "all-objects" {
            process::exit(EXIT);
        }
        self.0.publish(expected, bytes)?;
        process::exit(EXIT);
    }
}

#[test]
fn interrupted_publication_recovers_only_complete_snapshots() -> Result<()> {
    if let Ok(point) = std::env::var(POINT) {
        let store = Writer(Local::open("disposable")?, point, Cell::new(0));
        let mut child = Vault::open(store, PASSWORD, None)?;
        child.add_many(["first", "second"].map(|path| Import {
            modified: None,
            path,
            tags: &["ready"],
            size: BODY.len() as u64,
            open: || Ok(BODY),
        }))?;
        panic!("writer should have stopped");
    }

    let root = tempdir()?;
    let path = root.path().join("disposable");
    let initial = Vault::create(Local::create(&path)?, PASSWORD)?.checkpoint()?;
    for point in ["chunk", "page", "all-objects", "head"] {
        let child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "interrupted_publication_recovers_only_complete_snapshots",
            ])
            .current_dir(root.path())
            .env(POINT, point)
            .output()?;
        assert_eq!(child.status.code(), Some(EXIT), "{point}: {child:?}");
        let vault = Vault::open(Local::open(&path)?, PASSWORD, Some(initial))?;
        vault.verify()?;
        if point == "head" {
            assert!(vault.checkpoint()? != initial);
            assert_eq!(vault.files()?.len(), 2);
            for path in ["first", "second"] {
                let mut out = [0; BODY.len()];
                assert_eq!(vault.read_at(path, 0, &mut out)?, BODY.len());
                assert_eq!(out, BODY);
            }
        } else {
            assert!(vault.checkpoint()? == initial);
            assert!(vault.files()?.is_empty());
        }
    }
    Ok(())
}
