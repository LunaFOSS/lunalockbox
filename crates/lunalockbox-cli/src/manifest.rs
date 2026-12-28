//! Plaintext import metadata stays local to this client.
use std::fs::{File, Metadata};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use lunalockbox::{Error, Result, Vault, store::Store};
use serde::Deserialize;
use zeroize::Zeroizing;

const MAX_LINE: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    path: String,
    tags: Vec<String>,
}

fn parse(line: &[u8]) -> Result<(String, Vec<String>)> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > MAX_LINE {
        return Err(Error::TooLarge);
    }
    // Serde can also deserialize a struct from a positional array.
    if !line.trim_ascii_start().starts_with(b"{") {
        return Err(Error::InvalidInput);
    }
    let row: Row = serde_json::from_slice(line).map_err(|_| Error::InvalidInput)?;
    Ok((row.path, row.tags))
}

fn unchanged(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

pub(super) fn import(
    vault: &mut Vault<impl Store>,
    source: &Path,
    folder: &str,
    path: &Path,
) -> Result<usize> {
    let before = path.symlink_metadata()?;
    if !before.is_file()
        || before.nlink() != 1
        || path.canonicalize()?.starts_with(source.canonicalize()?)
    {
        eprintln!("Use a separate regular manifest file outside the source tree.");
        return Err(Error::InvalidInput);
    }
    let (file, _) = super::regular_input(path)?;
    if !unchanged(&before, &file.metadata()?) {
        return Err(Error::Unavailable);
    }
    let format = vault.format_version()?;
    let mut number = 0;
    let mut needs_v2 = false;
    // Inspect the borrowed row so the library still owns and wipes its contents on failure.
    let input = rows(file, before, &mut number).inspect(|row| {
        needs_v2 = row
            .as_ref()
            .is_ok_and(|(_, tags)| super::needs_v2(format, tags));
    });
    let result = vault.import_tree_tagged(source, folder, input);
    match result {
        Err(Error::NotFound) => eprintln!("Missing manifest entries for source files."),
        Err(Error::InvalidInput) if needs_v2 => {
            eprintln!(
                "This v1 vault cannot store a tag on manifest line {number}. Use a v2 vault to keep it."
            );
        }
        Err(Error::InvalidInput | Error::TooLarge) if number > 0 => {
            eprintln!("Check the path, tags and limits at manifest line {number}.");
        }
        _ => {}
    }
    result
}

// The iterator owns the reader and wiping buffer so they drop before staging.
fn rows(
    file: File,
    before: Metadata,
    number: &mut u64,
) -> impl Iterator<Item = Result<(String, Vec<String>)>> {
    let mut input = BufReader::new(file);
    // Bound the read itself, including room for CRLF. Reuse one allocation.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE + 2));
    let mut bytes = 0;
    let mut next = move || -> Result<Option<_>> {
        line.clear();
        let n = input
            .by_ref()
            .take((MAX_LINE + 2) as u64)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            if bytes != before.len() || !unchanged(&before, &input.get_ref().metadata()?) {
                return Err(Error::Unavailable);
            }
            *number = 0;
            return Ok(None);
        }
        *number += 1;
        bytes += n as u64;
        parse(&line).map(Some)
    };
    std::iter::from_fn(move || next().transpose())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_one_object_with_exact_fields_per_line() {
        for bad in [
            "",
            " ",
            "null",
            r#"["a",["x"]]"#,
            r#"{"path":"a"}"#,
            r#"{"tags":[]}"#,
            r#"{"path":"a","tags":"x"}"#,
            r#"{"path":"a","tags":[1]}"#,
            r#"{"path":"a","tags":[],"name":"b"}"#,
            r#"{"path":"a","path":"b","tags":[]}"#,
            r#"{"path":"a","tags":[],"tags":[]}"#,
            r#"{"path":"a","tags":[]}{}"#,
        ] {
            assert!(matches!(parse(bad.as_bytes()), Err(Error::InvalidInput)));
        }
        assert!(parse(b"{\"path\":\"\xff\",\"tags\":[]}").is_err());
    }

    #[test]
    fn line_limit_excludes_lf_or_crlf() {
        let mut data = br#"{"tags":["tag"],"path":"a"}"#.to_vec();
        data.resize(MAX_LINE, b' ');
        data.extend_from_slice(b"\r\n");
        assert_eq!(parse(&data).unwrap(), ("a".into(), vec!["tag".into()]));
        data[MAX_LINE] = b' ';
        assert!(matches!(parse(&data), Err(Error::TooLarge)));
    }
}
