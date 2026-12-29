#![cfg(all(unix, feature = "local"))]

use std::{collections::BTreeMap, fs, io, path::Path};

use lunalockbox::{Edit, Error, Import, Query, Result, Vault, store::Local};

const PW: &[u8] = b"page edit test";

fn reopen(vault: Vault<Local>, dir: &Path) -> Result<Vault<Local>> {
    let pin = vault.checkpoint()?;
    drop(vault);
    let next = Vault::open(Local::open(dir)?, PW, Some(pin))?;
    next.verify()?;
    Ok(next)
}

#[test]
fn swap_move_empty_and_refill_across_page_boundaries() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("vault");
    let mut vault = Vault::create(Local::create(&dir)?, PW)?;
    let initial = fs::read_dir(&dir)?.count();
    // 45 bytes of framing, 466 path bytes and one 1-byte tag ID give
    // exactly 512 rows per 256 KiB page. Only three files carry payloads.
    let pad = "x".repeat(230);
    let path = |i| format!("{i:04}/{pad}/{pad}");
    let mut expected: BTreeMap<_, _> = (0..2560).map(|i| (path(i), ["base"])).collect();
    let (left, right, moved) = (path(511), path(2048), path(1023));
    expected.insert(left.clone(), ["left"]);
    expected.insert(right.clone(), ["right"]);
    expected.insert(moved.clone(), ["moved"]);
    vault.add_many(expected.iter().map(|(path, tags)| {
        let body = if tags[0] == "base" {
            &[][..]
        } else {
            tags[0].as_bytes()
        };
        Import {
            modified: None,
            path,
            tags,
            size: body.len() as u64,
            open: move || Ok(body),
        }
    }))?;
    // One dictionary page, five file pages and three chunks.
    assert_eq!(fs::read_dir(&dir)?.count(), initial + 9);

    let destination = path(1700) + "y";
    vault.edit_many([
        Edit::Rename {
            path: &left,
            destination: &right,
        },
        Edit::Rename {
            path: &right,
            destination: &left,
        },
        Edit::Rename {
            path: &moved,
            destination: &destination,
        },
    ])?;
    expected.insert(left, ["right"]);
    expected.insert(right, ["left"]);
    expected.remove(&moved);
    expected.insert(destination, ["moved"]);

    // Delete the whole third page. Refilling the gap pushes the next page
    // over the split threshold because it gained the moved row above.
    let gap = path(1024)..path(1536);
    vault.edit_many(
        expected
            .range(gap.clone())
            .map(|(path, _)| Edit::Remove { path }),
    )?;
    let mut vault = reopen(vault, &dir)?;
    let kept = expected.keys().filter(|p| !gap.contains(p));
    assert!(
        vault
            .files()?
            .iter()
            .map(|f| f.path())
            .eq(kept.map(String::as_str))
    );
    let before_refill = fs::read_dir(&dir)?.count();
    vault.add_many(expected.range(gap).map(|(path, tags)| Import {
        modified: None,
        path,
        tags,
        size: 0,
        open: || Ok(io::empty()),
    }))?;
    assert_eq!(fs::read_dir(&dir)?.count(), before_refill + 3);
    let vault = reopen(vault, &dir)?;
    assert_eq!(vault.files()?.len(), expected.len());
    for (file, (path, tags)) in vault.files()?.iter().zip(expected) {
        assert_eq!(file.path(), path);
        assert_eq!(vault.tags(&path)?, tags);
        if tags[0] != "base" {
            let mut bytes = [0; 8];
            let n = vault.read_at(&path, 0, &mut bytes)?;
            assert_eq!(&bytes[..n], tags[0].as_bytes());
        }
    }
    Ok(())
}

#[test]
fn failed_edit_preserves_a_vacant_trailing_dictionary_slot() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("vault");
    let mut vault = Vault::create(Local::create(&dir)?, PW)?;
    vault.add("file", &["keep", "last"], 0, io::empty())?;
    vault.set_tags("file", &["keep"])?;
    let before = vault.checkpoint()?;
    // Reuse the trailing vacancy, extend the dictionary, then reject a duplicate.
    assert!(matches!(
        vault.set_tags("file", &["temporary", "extra", "temporary"]),
        Err(Error::InvalidInput)
    ));
    assert!(vault.checkpoint()? == before);
    assert_eq!(vault.tag_counts("")?.len(), 1);
    // A rename reuses the previous dictionary page, exposing a stale slot count.
    vault.rename("file", "moved")?;
    let mut vault = reopen(vault, &dir)?;
    for name in ["last", "extra", "last", "temporary"] {
        vault.set_tags("moved", &["keep", name])?;
        assert_eq!(vault.tag_counts("")?.len(), 2);
        assert_eq!(vault.search(&Query::parse(name)?)?.count(), 1);
    }
    let vault = reopen(vault, &dir)?;
    assert_eq!(vault.tags("moved")?, ["keep", "temporary"]);
    assert_eq!(vault.search(&Query::parse("last OR extra")?)?.count(), 0);
    Ok(())
}
