use std::iter::Peekable;
use std::vec::IntoIter;

use zeroize::Zeroizing;

use crate::{Error, Result};

mod index;
pub(crate) use index::Index;

pub(crate) const MAX_TAG_BYTES: usize = 256;
const MAX_QUERY_BYTES: usize = 8 * 1024;
const MAX_TOKENS: usize = 256;
const MAX_DEPTH: usize = 16;

/// Check a literal tag without changing its spelling or Unicode representation.
///
/// Tags have one or more nonempty colon-separated parts, up to 256 UTF-8 bytes
/// in total. Whitespace, controls, leading minus and `()|<>=` are reserved.
/// Use `tag:OR` to search for a tag named `OR`, and similarly for other keywords.
pub fn validate_tag(tag: &str) -> Result<()> {
    if tag.len() > MAX_TAG_BYTES {
        return Err(Error::TooLarge);
    }
    if tag.starts_with('-')
        || tag.split(':').any(str::is_empty)
        || tag.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '(' | ')' | '|' | '<' | '>' | '=')
        })
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// Parsed search expression for an unlocked vault. Drop it when locking.
///
/// Each alternative is a conjunction. Only parenthesized expressions recurse.
/// Owned search strings and size operands are wiped on drop. The caller owns
/// the original query text and is responsible for clearing it.
pub struct Query {
    alternatives: Vec<Vec<Term>>,
}

struct Term {
    negated: bool,
    predicate: Predicate,
}

enum Predicate {
    Tag(Zeroizing<String>),
    Extension(Zeroizing<String>),
    Size(fn(u64, u64) -> bool, Zeroizing<u64>),
    Group(Query),
}

type Tokens<'a> = Peekable<IntoIter<&'a str>>;

fn tokenize(mut input: &str) -> Result<Tokens<'_>> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(Error::TooLarge);
    }
    let mut tokens = Vec::new();
    loop {
        input = input.trim_start();
        if input.is_empty() {
            return Ok(tokens.into_iter().peekable());
        }
        if tokens.len() >= MAX_TOKENS {
            return Err(Error::TooLarge);
        }
        // A minus inside a tag is literal, as in `black-and-white`.
        let len = if input.starts_with(['(', ')', '|', '-']) {
            1
        } else {
            input
                .find(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '|'))
                .unwrap_or(input.len())
        };
        let (token, rest) = input.split_at(len);
        tokens.push(token);
        input = rest;
    }
}

impl Query {
    /// Parse a nonempty expression. Prefix `-` negates the next term or group.
    /// Adjacent terms (or explicit `AND`) bind more tightly than `OR` or `|`.
    /// Parentheses override precedence, e.g. `(snow | ice) -night size:>=10MB`.
    ///
    /// Use `ext:pdf` for the final extension, `size:` with an optional `=`, `<`,
    /// `<=`, `>` or `>=` and an unsigned integer for file sizes. Units are bytes
    /// by default, or B, KB through TB and KiB through TiB, ignoring ASCII case.
    /// The `tag:` prefix treats the following tag literally, e.g. `tag:ext:pdf`.
    ///
    /// Invalid syntax returns [`Error::InvalidInput`]. [`Error::TooLarge`] covers
    /// more than 8 KiB, 256 tokens, 16 levels of parentheses, oversize tags or
    /// sizes exceeding the range of `u64` bytes.
    pub fn parse(input: &str) -> Result<Self> {
        let mut tokens = tokenize(input)?;
        let query = Self::expression(&mut tokens, 0)?;
        if tokens.next().is_some() {
            return Err(Error::InvalidInput);
        }
        Ok(query)
    }

    fn expression(tokens: &mut Tokens<'_>, depth: usize) -> Result<Self> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        let mut alternatives = Vec::new();
        loop {
            let mut terms = Vec::new();
            loop {
                let negated = tokens.next_if_eq(&"-").is_some();
                let predicate = match tokens.next().ok_or(Error::InvalidInput)? {
                    "(" => {
                        let nested = Self::expression(tokens, depth + 1)?;
                        if tokens.next() != Some(")") {
                            return Err(Error::InvalidInput);
                        }
                        Predicate::Group(nested)
                    }
                    ")" | "AND" | "OR" | "|" | "-" => return Err(Error::InvalidInput),
                    word => Predicate::parse(word)?,
                };
                terms.push(Term { negated, predicate });
                match tokens.peek().copied() {
                    None | Some(")" | "OR" | "|") => break,
                    Some("AND") => {
                        tokens.next();
                    }
                    _ => {}
                }
            }
            alternatives.push(terms);
            if tokens.next_if_eq(&"OR").is_none() && tokens.next_if_eq(&"|").is_none() {
                return Ok(Self { alternatives });
            }
        }
    }

    /// Match a vault-relative path, plaintext length in bytes and tags sorted
    /// in ascending Rust string order. Tags are exact and case-sensitive.
    /// Extension matching ignores ASCII case and considers only the basename.
    pub fn matches(&self, path: &str, size: u64, tags: &[String]) -> bool {
        self.alternatives.iter().any(|terms| {
            terms
                .iter()
                .all(|term| term.predicate.matches(path, size, tags) != term.negated)
        })
    }
}

impl Predicate {
    fn parse(word: &str) -> Result<Self> {
        if let Some(size) = word.strip_prefix("size:") {
            return Self::size(size);
        }
        if let Some(ext) = word.strip_prefix("ext:") {
            validate_tag(ext)?;
            if ext.contains([':', '.', '/', '\\']) {
                return Err(Error::InvalidInput);
            }
            return Ok(Self::Extension(Zeroizing::new(ext.to_owned())));
        }
        let tag = word.strip_prefix("tag:").unwrap_or(word);
        validate_tag(tag)?;
        Ok(Self::Tag(Zeroizing::new(tag.to_owned())))
    }

    fn size(input: &str) -> Result<Self> {
        let start = input
            .find(|c: char| c.is_ascii_digit())
            .ok_or(Error::InvalidInput)?;
        let (operator, value) = input.split_at(start);
        let compare: fn(u64, u64) -> bool = match operator {
            "" | "=" => |a, b| a == b,
            ">" => |a, b| a > b,
            ">=" => |a, b| a >= b,
            "<" => |a, b| a < b,
            "<=" => |a, b| a <= b,
            _ => return Err(Error::InvalidInput),
        };
        let end = value
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(value.len());
        let (number, unit) = value.split_at(end);
        let scale = [
            ("", 1),
            ("B", 1),
            ("KB", 1_000),
            ("MB", 1_000_000),
            ("GB", 1_000_000_000),
            ("TB", 1_000_000_000_000),
            ("KiB", 1 << 10),
            ("MiB", 1 << 20),
            ("GiB", 1 << 30),
            ("TiB", 1 << 40),
        ]
        .into_iter()
        .find(|(name, _)| unit.eq_ignore_ascii_case(name))
        .ok_or(Error::InvalidInput)?
        .1;
        let bytes = number
            .parse::<u64>()
            .map_err(|_| Error::TooLarge)?
            .checked_mul(scale)
            .ok_or(Error::TooLarge)?;
        Ok(Self::Size(compare, Zeroizing::new(bytes)))
    }

    fn matches(&self, path: &str, size: u64, tags: &[String]) -> bool {
        match self {
            Self::Tag(tag) => tags.binary_search(tag).is_ok(),
            Self::Extension(ext) => path
                .rsplit('/')
                .next()
                .and_then(|name| name.rsplit_once('.'))
                .is_some_and(|(stem, suffix)| !stem.is_empty() && suffix.eq_ignore_ascii_case(ext)),
            Self::Size(compare, target) => compare(size, **target),
            Self::Group(query) => query.matches(path, size, tags),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_grouping_and_negation() {
        let tags = ["black-and-white", "location:Ísland", "snow"].map(String::from);
        let matches = |s| Query::parse(s).unwrap().matches("album/1.jpg", 0, &tags);
        assert!(matches("snow OR ice night"));
        assert!(!matches("(snow OR ice) night"));
        assert!(matches("location:Ísland AND (sand|snow) -night"));
        assert!(!matches("-(snow|sand)"));
        assert!(matches("black-and-white -(sand snow)"));
        assert!(!matches("Snow | location:ísland"));
        assert!(!matches("location:I\u{301}sland"));
    }

    #[test]
    fn reserved_literals_and_final_extension() {
        let tags = ["AND", "OR", "ext:pdf", "size:0", "tag:one"].map(String::from);
        let literals = Query::parse("tag:AND tag:OR tag:ext:pdf tag:size:0 tag:tag:one").unwrap();
        assert!(literals.matches("notes", 2, &tags));
        let pdf = Query::parse("ext:pdf").unwrap();
        assert!(pdf.matches("draft/file.txt.PdF", 2, &[]));
        assert!(!pdf.matches("folder.pdf/notes", 2, &tags));
        assert!(!pdf.matches(".pdf", 2, &tags));
    }

    #[test]
    fn size_uses_checked_decimal_and_binary_units() {
        let matches = |s| Query::parse(s).unwrap().matches("a", 10_000_000, &[]);
        assert!(matches("size:>=10MB size:<10MiB size:>9mib"));
        assert!(matches("size:10000000 size:=10000KB size:<=10000000B"));
        assert!(!matches("size:<10MB | size:>10MB"));
        for query in ["size:18446744073709551616", "size:18446744073709551615TiB"] {
            assert!(matches!(Query::parse(query), Err(Error::TooLarge)));
        }
    }

    #[test]
    fn invalid_tags_and_expressions_are_rejected() {
        for tag in [
            "", "-", "-abc", ":a", "a:", "a::b", "a b", "a|b", "a(b)", "a\0", "a\u{a0}b",
        ] {
            assert!(matches!(validate_tag(tag), Err(Error::InvalidInput)));
        }
        for input in [
            "",
            "  ",
            "()",
            "(x",
            "x)",
            "x OR",
            "x AND | y",
            "OR x",
            "x || y",
            "-",
            "--x",
            "tag:",
            "ext:",
            "ext:a.b",
            "size:",
            "size:-2",
            "size:1.5MB",
            "size:1XX",
        ] {
            assert!(matches!(Query::parse(input), Err(Error::InvalidInput)));
        }
    }

    #[test]
    fn byte_token_and_nesting_limits_are_independent() {
        let tag = "é".repeat(MAX_TAG_BYTES / 2);
        assert!(validate_tag(&tag).is_ok());
        let query = format!("tag:{tag}");
        let padded = format!("{query}{}", " ".repeat(MAX_QUERY_BYTES - query.len()));
        assert!(Query::parse(&padded).unwrap().matches("a", 0, &[tag]));
        assert!(matches!(
            validate_tag(&"é".repeat(MAX_TAG_BYTES / 2 + 1)),
            Err(Error::TooLarge)
        ));
        assert!(matches!(
            Query::parse(&(padded + " ")),
            Err(Error::TooLarge)
        ));
        let flat = "-x ".repeat(MAX_TOKENS / 2);
        assert!(Query::parse(&flat).unwrap().matches("a", 0, &[]));
        assert!(matches!(Query::parse(&(flat + "x")), Err(Error::TooLarge)));
        let alternatives = "x|".repeat(MAX_TOKENS / 2 - 1) + "-y";
        assert!(Query::parse(&alternatives).unwrap().matches("a", 0, &[]));
        assert!(matches!(
            Query::parse(&(alternatives + "|z")),
            Err(Error::TooLarge)
        ));
        let nested = format!("{}x{}", "(".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
        assert!(
            Query::parse(&nested)
                .unwrap()
                .matches("a", 0, &["x".into()])
        );
        assert!(matches!(
            Query::parse(&format!("({nested})")),
            Err(Error::TooLarge)
        ));
    }
}
