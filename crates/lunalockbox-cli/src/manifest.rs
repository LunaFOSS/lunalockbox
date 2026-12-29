//! Keep plaintext and format-specific parsing local to the importing client.
use std::fs::Metadata;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use lunalockbox::{Error, Result, Vault, parse_tag_list, store::Store};
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

mod json;
type Row = (String, Vec<String>);
const MAX_TAGS: usize = u16::MAX as usize;
const MAX_LINE: usize = 1024 * 1024;

fn unchanged(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

/// A late I/O or identity error is an input error for the entire batch.
/// The caller must exhaust this iterator before committing any changes.
pub(super) fn read<'a>(
    path: &Path,
    source: Option<&Path>,
    number: &'a mut u64,
) -> Result<impl Iterator<Item = Result<Row>> + use<'a>> {
    let before = path.symlink_metadata()?;
    if !before.is_file()
        || before.nlink() != 1
        || match source {
            Some(root) => path.canonicalize()?.starts_with(root.canonicalize()?),
            None => false,
        }
    {
        eprintln!("Use a separate regular manifest file outside the source tree.");
        return Err(Error::InvalidInput);
    }
    let (file, _) = super::regular_input(path)?;
    if !unchanged(&before, &file.metadata()?) {
        return Err(Error::Unavailable);
    }
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let mut input = BufReader::new(file);
    let mut rows = Rows::new(ext, &mut input)?;
    *number = 0;
    let mut done = false;
    let mut next = move || {
        if !done {
            done = true;
            if let Some(row) = rows.next(&mut input, number)? {
                done = false;
                return Ok(Some(row));
            }
            *number = 0;
            if input.stream_position()? != before.len()
                || !unchanged(&before, &input.get_ref().metadata()?)
            {
                return Err(Error::Unavailable);
            }
        }
        Ok(None)
    };
    Ok(std::iter::from_fn(move || next().transpose()))
}

/// One JSON object per file. Write tag strings directly from the open vault.
pub(super) fn write(out: &mut impl Write, vault: &Vault<impl Store>) -> Result<()> {
    #[derive(Serialize)]
    struct Export<'a> {
        path: &'a str,
        tags: Vec<&'a str>,
    }

    let mut writer = BufWriter::new(out);
    let result = (|| {
        for file in vault.files()? {
            let row = Export {
                path: file.path(),
                tags: vault.tags(file.path())?,
            };
            serde_json::to_writer(&mut writer, &row).map_err(|_| Error::Unavailable)?;
            writer.write_all(b"\n")?;
        }
        Ok(writer.flush()?)
    })();
    if let (_, Ok(mut buffer)) = writer.into_parts() {
        buffer.zeroize();
    }
    result
}

enum Rows {
    Json(json::Layout),
    Lines {
        separator: Option<char>,
        header: bool,
        buffer: Zeroizing<Vec<u8>>,
    },
}

impl Rows {
    fn new(ext: &str, input: &mut impl BufRead) -> Result<Self> {
        if input.fill_buf()?.starts_with(b"\xef\xbb\xbf") {
            input.consume(3);
        }
        let separator = match ext.to_ascii_lowercase().as_str() {
            "csv" => Some(','),
            "tsv" => Some('\t'),
            "txt" => None,
            "json" => return Ok(Self::Json(json::Layout::open(input)?)),
            // Preserve JSON Lines for extensionless files and custom suffixes.
            _ => return Ok(Self::Json(json::Layout::Lines)),
        };
        Ok(Self::Lines {
            separator,
            header: true,
            buffer: Zeroizing::new(Vec::with_capacity(MAX_LINE + 2)),
        })
    }

    fn next(&mut self, input: &mut impl BufRead, number: &mut u64) -> Result<Option<Row>> {
        let (separator, header, buffer) = match self {
            Self::Lines {
                separator,
                header,
                buffer,
            } => (separator, header, buffer),
            Self::Json(layout) => return layout.next(input, number),
        };
        loop {
            buffer.as_mut_slice().zeroize();
            buffer.clear();
            if input
                .take((MAX_LINE + 2) as u64)
                .read_until(b'\n', buffer)?
                == 0
            {
                return Ok(None);
            }
            *number += 1;
            let line = buffer.strip_suffix(b"\n").unwrap_or(buffer);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.len() > MAX_LINE {
                return Err(Error::TooLarge);
            }
            if line.is_empty() {
                continue;
            }
            let line = std::str::from_utf8(line).map_err(|_| Error::InvalidInput)?;
            let Some(delim) = *separator else {
                let (path, labels) = line.split_once('\t').ok_or(Error::InvalidInput)?;
                let mut tags = parse_tag_list(labels)?;
                return Ok(Some((path.into(), std::mem::take(&mut *tags))));
            };
            // Exact, unquoted header only. Quote "path" to import it as data.
            if std::mem::take(header)
                && matches!(line.split_once(delim), Some(("path", "tags" | "tag")))
            {
                continue;
            }
            return delimited(line, delim).map(Some);
        }
    }
}

// Vault paths and tags cannot contain CR or LF. Require balanced CSV quoting
// on one physical line and preserve all whitespace in nonempty cells.
fn delimited(mut line: &str, delimiter: char) -> Result<Row> {
    let mut fields = Zeroizing::new(Vec::new());
    loop {
        let field = if let Some(mut quoted) = line.strip_prefix('"') {
            let mut value = Zeroizing::new(String::new());
            loop {
                let (part, rest) = quoted.split_once('"').ok_or(Error::InvalidInput)?;
                value.push_str(part);
                if let Some(next) = rest.strip_prefix('"') {
                    value.push('"');
                    quoted = next;
                } else {
                    line = rest;
                    break std::mem::take(&mut *value);
                }
            }
        } else {
            let (value, rest) = line.split_at(line.find(delimiter).unwrap_or(line.len()));
            if value.contains('"') {
                return Err(Error::InvalidInput);
            }
            line = rest;
            value.to_owned()
        };
        if fields.is_empty() || !field.is_empty() {
            fields.push(field);
            if fields.len() > 1 + MAX_TAGS {
                return Err(Error::TooLarge);
            }
        }
        if line.is_empty() {
            break;
        }
        line = line.strip_prefix(delimiter).ok_or(Error::InvalidInput)?;
    }
    Ok((fields.remove(0), std::mem::take(&mut *fields)))
}

#[cfg(test)]
mod tests;
