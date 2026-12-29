use std::iter::Peekable;
use std::time::SystemTime;
use std::vec::IntoIter;

use zeroize::Zeroizing;

use crate::{
    Error, Result,
    catalog::{MAX_PATH, nanos},
    validate_path,
};

mod index;
pub(crate) use index::{Index, positions};

/// Maximum length of one literal label, measured in UTF-8 bytes.
pub const MAX_TAG_BYTES: usize = 4096;
const MAX_QUERY_BYTES: usize = 64 * 1024;
const MAX_TOKENS: usize = 256;
const MAX_DEPTH: usize = 16;
const DAY: i128 = 86_400_000_000_000;

/// Check a literal tag without changing its spelling or Unicode representation.
/// Tags contain 1–4,096 UTF-8 bytes and no control characters. Spaces and
/// punctuation are significant, including leading and trailing spaces.
pub fn validate_tag(tag: &str) -> Result<()> {
    if tag.len() > MAX_TAG_BYTES {
        return Err(Error::TooLarge);
    }
    if tag.is_empty() || tag.chars().any(char::is_control) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

// Shorthand query words reserve operators and namespace separators.
fn validate_word(tag: &str) -> Result<()> {
    validate_tag(tag)?;
    if tag.starts_with('-')
        || tag.split(':').any(str::is_empty)
        || tag
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '|' | '<' | '>' | '='))
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

const QUOTED: &str = "tag=\"";

fn quoted(
    input: &str,
    separator: fn(char) -> bool,
    limit: usize,
) -> Result<(Zeroizing<String>, &str)> {
    // Bound the allocation before decoding so no growth frees unwiped text.
    // Allocate for this value only, even when a prompt has thousands of labels.
    let mut chars = input.chars();
    let mut bytes = 0;
    while let Some(c) = chars.next() {
        let literal = match c {
            '"' => {
                let rest = chars.as_str();
                if !rest.is_empty() && !rest.starts_with(separator) {
                    return Err(Error::InvalidInput);
                }
                let mut value = Zeroizing::new(String::with_capacity(bytes));
                let mut encoded = input[..input.len() - rest.len() - 1].chars();
                while let Some(c) = encoded.next() {
                    value.push(if c == '\\' {
                        encoded.next().ok_or(Error::InvalidInput)?
                    } else {
                        c
                    });
                }
                return Ok((value, rest));
            }
            '\\' => match chars.next() {
                Some(c @ ('"' | '\\')) => c,
                _ => return Err(Error::InvalidInput),
            },
            c => c,
        };
        bytes += literal.len_utf8();
        if bytes > limit {
            return Err(Error::TooLarge);
        }
    }
    Err(Error::InvalidInput)
}

/// Split a private prompt into whitespace-separated tags. Use `tag="blue sky"`
/// for an exact label with spaces. Inside a quoted label, `\"` and `\\`
/// encode a quote and a backslash. Unquoted words keep their exact spelling.
/// A blank answer returns an empty list. The caller owns the prompt text.
pub fn parse_tag_list(mut input: &str) -> Result<Zeroizing<Vec<String>>> {
    let mut tags = Zeroizing::new(Vec::new());
    loop {
        input = input.trim_start();
        if input.is_empty() {
            return Ok(tags);
        }
        if tags.len() == u16::MAX as usize {
            return Err(Error::TooLarge);
        }
        if let Some(body) = input.strip_prefix(QUOTED) {
            let (mut tag, rest) = quoted(body, char::is_whitespace, MAX_TAG_BYTES)?;
            validate_tag(&tag)?;
            tags.push(std::mem::take(&mut *tag));
            input = rest;
        } else {
            let (tag, rest) =
                input.split_at(input.find(char::is_whitespace).unwrap_or(input.len()));
            validate_tag(tag)?;
            tags.push(tag.to_owned());
            input = rest;
        }
    }
}

/// Comparison between a file property and the supplied value.
#[derive(Clone, Copy)]
pub enum Comparison {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Comparison {
    fn parse(input: &str) -> Result<(Self, &str)> {
        let start = input
            .find(|c: char| c.is_ascii_digit())
            .ok_or(Error::InvalidInput)?;
        let (operator, value) = input.split_at(start);
        let comparison = match operator {
            "" | "=" => Self::Eq,
            ">" => Self::Gt,
            ">=" => Self::Ge,
            "<" => Self::Lt,
            "<=" => Self::Le,
            _ => return Err(Error::InvalidInput),
        };
        Ok((comparison, value))
    }

    fn test<T: Ord>(self, actual: T, target: T) -> bool {
        match self {
            Self::Eq => actual == target,
            Self::Lt => actual < target,
            Self::Le => actual <= target,
            Self::Gt => actual > target,
            Self::Ge => actual >= target,
        }
    }
}

/// Literal arguments for [Query::from_filter]. No escaping or parsing is applied.
#[derive(Clone, Copy)]
pub enum Filter<'a> {
    Tag(&'a str),
    /// Match the exact basename, including extension.
    Name(&'a str),
    /// Match descendants of a vault-relative folder at any depth.
    Folder(&'a str),
    /// Match the final extension without a leading dot, ignoring ASCII case.
    Extension(&'a str),
    /// Compare the plaintext length in bytes.
    Size(Comparison, u64),
    /// Compare the exact original modification instant. Missing times never match.
    Modified(Comparison, SystemTime),
    All(&'a [Filter<'a>]),
    Any(&'a [Filter<'a>]),
    Not(&'a Filter<'a>),
}

/// Compiled search expression for an unlocked vault. Drop it when locking.
///
/// Each alternative is a conjunction. Owned predicate operands are wiped
/// on drop. The caller owns the original query text or filter data.
pub struct Query {
    alternatives: Vec<Vec<Term>>,
}

struct Term {
    negated: bool,
    predicate: Predicate,
}

enum Predicate {
    Tag(Zeroizing<String>),
    Name(Zeroizing<String>),
    Folder(Zeroizing<String>),
    Extension(Zeroizing<String>),
    Size(Comparison, Zeroizing<u64>),
    Modified(Comparison, Zeroizing<i128>),
    Day(Comparison, Zeroizing<i128>),
    Group(Query),
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Tag,
    Name,
    Folder,
    Extension,
}

impl Field {
    fn predicate(self, text: &str) -> Result<Predicate> {
        match self {
            Self::Tag => validate_tag(text)?,
            Self::Folder => validate_path(text)?,
            Self::Name | Self::Extension => {
                validate_path(text)?;
                if text.contains('/') || self == Self::Extension && text.contains('.') {
                    return Err(Error::InvalidInput);
                }
            }
        }
        let value = Zeroizing::new(text.to_owned());
        Ok(match self {
            Self::Tag => Predicate::Tag(value),
            Self::Name => Predicate::Name(value),
            Self::Folder => Predicate::Folder(value),
            Self::Extension => Predicate::Extension(value),
        })
    }
}

#[derive(PartialEq)]
enum Token<'a> {
    Word(&'a str),
    Literal(Field, Zeroizing<String>),
}

type Tokens<'a> = Peekable<IntoIter<Token<'a>>>;

fn separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '(' | ')' | '|')
}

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
        if let Some((field, body)) = [
            (QUOTED, Field::Tag),
            ("name=\"", Field::Name),
            ("folder=\"", Field::Folder),
            ("ext=\"", Field::Extension),
        ]
        .into_iter()
        .find_map(|(prefix, field)| input.strip_prefix(prefix).map(|body| (field, body)))
        {
            let (value, rest) = quoted(body, separator, MAX_PATH.max(MAX_TAG_BYTES))?;
            tokens.push(Token::Literal(field, value));
            input = rest;
            continue;
        }
        // A minus inside a tag is literal, as in `black-and-white`.
        let len = if input.starts_with(['(', ')', '|', '-']) {
            1
        } else {
            input.find(separator).unwrap_or(input.len())
        };
        let (token, rest) = input.split_at(len);
        tokens.push(Token::Word(token));
        input = rest;
    }
}

impl Query {
    /// Build a query using literal values with no query-language escaping.
    /// Nonempty groups may nest up to 16 levels and use up to 256 nodes total.
    ///
    /// ```
    /// use lunalockbox::{Filter, Query};
    /// let query = Query::from_filter(Filter::All(&[
    ///     Filter::Folder("album"),
    ///     Filter::Any(&[Filter::Tag("cat"), Filter::Tag("blue sky")]),
    ///     Filter::Not(&Filter::Tag("-draft")),
    /// ]))?;
    /// assert!(query.matches("album/photo.jpg", 10, &["blue sky".into()]));
    /// # Ok::<_, lunalockbox::Error>(())
    /// ```
    pub fn from_filter(filter: Filter<'_>) -> Result<Self> {
        let mut remaining = MAX_TOKENS;
        let term = Term::compile(filter, 0, &mut remaining)?;
        Ok(Self {
            alternatives: vec![vec![term]],
        })
    }

    /// Parse a nonempty expression. Prefix `-` negates the next term or group.
    /// Adjacent terms (or explicit `AND`) bind more tightly than `OR` or `|`.
    /// Parentheses override precedence, e.g. `(snow | ice) -night size:>=10MB`.
    ///
    /// Use `ext:pdf` for the final extension, `size:` with an optional `=`, `<`,
    /// `<=`, `>` or `>=` and an unsigned integer for file sizes. Units are bytes
    /// by default, or B, KB through TB and KiB through TiB, ignoring ASCII case.
    /// `modified:>=2025-01-01` uses the same comparisons on UTC calendar days.
    /// The `tag:` prefix treats the following tag literally, e.g. `tag:ext:pdf`.
    /// For any tag, including spaces or punctuation, use `tag="blue sky (day)"`.
    /// Use `name="a.jpg"` for an exact basename, `folder="a/b"` for descendants
    /// and `ext="jpg"` for a literal extension. See [parse_tag_list] for escapes.
    ///
    /// Invalid syntax returns [Error::InvalidInput]. [Error::TooLarge] covers
    /// more than 64 KiB, 256 tokens, 16 levels of parentheses, oversize tags or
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
        use Token::{Literal, Word};

        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        let mut alternatives = Vec::new();
        loop {
            let mut terms = Vec::new();
            loop {
                let negated = tokens.next_if_eq(&Word("-")).is_some();
                let predicate = match tokens.next().ok_or(Error::InvalidInput)? {
                    Literal(field, value) => field.predicate(&value)?,
                    Word("(") => {
                        let nested = Self::expression(tokens, depth + 1)?;
                        if tokens.next() != Some(Word(")")) {
                            return Err(Error::InvalidInput);
                        }
                        Predicate::Group(nested)
                    }
                    Word(")" | "AND" | "OR" | "|" | "-") => return Err(Error::InvalidInput),
                    Word(word) => Predicate::parse(word)?,
                };
                terms.push(Term { negated, predicate });
                match tokens.peek() {
                    None | Some(Word(")" | "OR" | "|")) => break,
                    Some(Word("AND")) => {
                        tokens.next();
                    }
                    _ => {}
                }
            }
            alternatives.push(terms);
            if tokens.next_if_eq(&Word("OR")).is_none() && tokens.next_if_eq(&Word("|")).is_none() {
                return Ok(Self { alternatives });
            }
        }
    }

    /// Match a vault-relative path, plaintext length in bytes and tags sorted
    /// in ascending Rust string order. The modification time is unknown.
    pub fn matches(&self, path: &str, size: u64, tags: &[String]) -> bool {
        self.matches_meta(path, size, tags, None)
    }

    /// Like [Self::matches], with an optional original modification time.
    pub fn matches_with_modified(
        &self,
        path: &str,
        size: u64,
        tags: &[String],
        modified: Option<SystemTime>,
    ) -> bool {
        self.matches_meta(path, size, tags, modified.map(nanos))
    }

    fn matches_meta(&self, path: &str, size: u64, tags: &[String], modified: Option<i128>) -> bool {
        self.alternatives.iter().any(|terms| {
            terms
                .iter()
                .all(|term| term.predicate.matches(path, size, tags, modified) != term.negated)
        })
    }
}

impl Term {
    fn compile(filter: Filter<'_>, depth: usize, remaining: &mut usize) -> Result<Self> {
        if depth > MAX_DEPTH || *remaining == 0 {
            return Err(Error::TooLarge);
        }
        *remaining -= 1;
        let predicate = match filter {
            Filter::Tag(tag) => Field::Tag.predicate(tag)?,
            Filter::Name(name) => Field::Name.predicate(name)?,
            Filter::Folder(folder) => Field::Folder.predicate(folder)?,
            Filter::Extension(ext) => Field::Extension.predicate(ext)?,
            Filter::Size(cmp, size) => Predicate::Size(cmp, Zeroizing::new(size)),
            Filter::Modified(cmp, time) => Predicate::Modified(cmp, Zeroizing::new(nanos(time))),
            Filter::Not(child) => {
                let mut term = Self::compile(*child, depth + 1, remaining)?;
                term.negated = !term.negated;
                return Ok(term);
            }
            Filter::All(children) | Filter::Any(children) => {
                if children.is_empty() {
                    return Err(Error::InvalidInput);
                }
                if children.len() > *remaining {
                    return Err(Error::TooLarge);
                }
                let terms = children
                    .iter()
                    .map(|child| Self::compile(*child, depth + 1, remaining));
                let alternatives = match filter {
                    Filter::All(_) => vec![terms.collect::<Result<_>>()?],
                    _ => terms.map(|term| Ok(vec![term?])).collect::<Result<_>>()?,
                };
                Predicate::Group(Query { alternatives })
            }
        };
        Ok(Self {
            negated: false,
            predicate,
        })
    }
}

impl Predicate {
    fn parse(word: &str) -> Result<Self> {
        if let Some(size) = word.strip_prefix("size:") {
            return Self::size(size);
        }
        if let Some(date) = word.strip_prefix("modified:") {
            return Self::day(date);
        }
        if let Some(ext) = word.strip_prefix("ext:") {
            validate_word(ext)?;
            return Field::Extension.predicate(ext);
        }
        let tag = word.strip_prefix("tag:").unwrap_or(word);
        validate_word(tag)?;
        Ok(Self::Tag(Zeroizing::new(tag.to_owned())))
    }

    fn day(input: &str) -> Result<Self> {
        let (comparison, value) = Comparison::parse(input)?;
        let mut parts = value.split('-');
        let mut number = |len| {
            let part = parts.next().ok_or(Error::InvalidInput)?;
            if part.len() != len || !part.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Error::InvalidInput);
            }
            part.parse::<i32>().map_err(|_| Error::InvalidInput)
        };
        let year = number(4)?;
        let month = (number(2)? as u8)
            .try_into()
            .map_err(|_| Error::InvalidInput)?;
        let day = number(2)? as u8;
        if parts.next().is_some() {
            return Err(Error::InvalidInput);
        }
        let date =
            time::Date::from_calendar_date(year, month, day).map_err(|_| Error::InvalidInput)?;
        let days = date
            .midnight()
            .assume_utc()
            .unix_timestamp_nanos()
            .div_euclid(DAY);
        Ok(Self::Day(comparison, Zeroizing::new(days)))
    }

    fn size(input: &str) -> Result<Self> {
        let (compare, value) = Comparison::parse(input)?;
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

    fn matches(&self, path: &str, size: u64, tags: &[String], modified: Option<i128>) -> bool {
        match self {
            Self::Tag(tag) => tags.binary_search(tag).is_ok(),
            Self::Name(name) => path.rsplit('/').next() == Some(name.as_str()),
            Self::Folder(folder) => path
                .strip_prefix(folder.as_str())
                .is_some_and(|s| s.starts_with('/')),
            Self::Extension(ext) => path
                .rsplit('/')
                .next()
                .and_then(|name| name.rsplit_once('.'))
                .is_some_and(|(stem, suffix)| !stem.is_empty() && suffix.eq_ignore_ascii_case(ext)),
            Self::Size(compare, target) => compare.test(size, **target),
            Self::Modified(compare, target) => modified.is_some_and(|t| compare.test(t, **target)),
            Self::Day(compare, target) => {
                modified.is_some_and(|t| compare.test(t.div_euclid(DAY), **target))
            }
            Self::Group(query) => query.matches_meta(path, size, tags, modified),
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
    fn literal_prompt_and_search_round_trip_exact_tags() {
        assert!(parse_tag_list(" \t ").unwrap().is_empty());
        let mut tags = parse_tag_list(
            r#"  artist:name_(series) tag=" blue sky " :) tag="-x|y" tag="か\"き\\く" -x OR "#,
        )
        .unwrap();
        assert_eq!(
            tags.as_slice(),
            [
                "artist:name_(series)",
                " blue sky ",
                ":)",
                "-x|y",
                "か\"き\\く",
                "-x",
                "OR"
            ]
        );
        tags.sort_unstable();
        let matches = |s| Query::parse(s).unwrap().matches("photo.jpg", 123, &tags);
        assert!(matches(
            r#"(tag="artist:name_(series)"|snow) tag=" blue sky " AND tag=":)" -night"#
        ));
        assert!(matches(
            r#"tag="-x|y" tag="か\"き\\く" tag="-x" tag="OR" ext:jpg"#
        ));
        assert!(!matches(
            r#"tag="blue sky" OR tag=" blue sky " -tag="-x|y""#
        ));
        assert!(!matches(r#"-tag=":)" | tag="ext:jpg""#));
        assert!(!matches(r#"tag="size:>=1""#));
    }

    #[test]
    fn shorthand_quote_and_backslash_tags_keep_their_meaning() {
        for spelling in [r#""rain""#, r"a\b", r#""unfinished"#] {
            validate_word(spelling).unwrap();
            let tags = parse_tag_list(spelling).unwrap();
            assert_eq!(tags.as_slice(), [spelling]);
            for term in [spelling.to_owned(), format!("tag:{spelling}")] {
                assert!(Query::parse(&term).unwrap().matches("f", 0, &tags));
            }
        }
    }

    #[test]
    fn quoted_tags_reject_broken_escapes_controls_and_trailing_input() {
        for input in [
            r#"tag="""#,
            r#"tag="unterminated"#,
            r#"tag="\""#,
            r#"tag="a\q""#,
            r#"tag="a"suffix"#,
            r#"tag="a"tag="b""#,
            "tag=\"a\nb\"",
            "tag=\"\0\"",
            "tag=\"abc\\",
        ] {
            assert!(matches!(parse_tag_list(input), Err(Error::InvalidInput)));
            assert!(matches!(Query::parse(input), Err(Error::InvalidInput)));
        }
        assert!(parse_tag_list(r#"tag="a"|b"#).is_err());
        assert!(Query::parse(r#"tag="a"|b"#).is_ok());
    }

    #[test]
    fn quoted_lengths_count_decoded_bytes_and_each_literal_is_one_token() {
        let escaped = r"\\".repeat(MAX_TAG_BYTES);
        let text = format!(r#"tag="{escaped}""#);
        let tags = parse_tag_list(&text).unwrap();
        assert_eq!(tags[0], "\\".repeat(MAX_TAG_BYTES));
        assert!(Query::parse(&text).unwrap().matches("f", 0, &tags));
        let too_long = format!(r#"tag="{escaped}é""#);
        assert!(matches!(parse_tag_list(&too_long), Err(Error::TooLarge)));
        assert!(matches!(Query::parse(&too_long), Err(Error::TooLarge)));
        let many = r#"tag="(a | b)" "#.repeat(MAX_TOKENS);
        assert!(
            Query::parse(&many)
                .unwrap()
                .matches("f", 0, &["(a | b)".into()])
        );
        assert!(matches!(Query::parse(&(many + "x")), Err(Error::TooLarge)));
    }

    #[test]
    fn invalid_tags_and_expressions_are_rejected() {
        for tag in [
            "-", "-abc", ":a", "a:", "a::b", "a b", "a|b", "a(b)", "a\u{a0}b", "<a=b>", " ",
        ] {
            assert!(validate_tag(tag).is_ok());
            assert!(matches!(validate_word(tag), Err(Error::InvalidInput)));
        }
        for tag in ["", "a\0", "a\tb", "abc\u{7f}", "\u{85}"] {
            assert!(matches!(validate_tag(tag), Err(Error::InvalidInput)));
            assert!(matches!(validate_word(tag), Err(Error::InvalidInput)));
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
            "tag:-x",
            "tag:a::b",
            "x=y",
            "ext:",
            "ext:a.b",
            "ext:x=y",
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

    #[test]
    fn text_and_typed_filters_share_literal_values_and_component_boundaries() -> Result<()> {
        let typed = Query::from_filter(Filter::All(&[
            Filter::Folder("Summer 2024"),
            Filter::Any(&[Filter::Tag("a b"), Filter::Tag("OR")]),
            Filter::Name(r#"8:00 "x"\y.JPG (copy)"#),
            Filter::Extension("jpg (copy)"),
            Filter::Size(Comparison::Lt, 10),
            Filter::Not(&Filter::Tag("hidden")),
        ]))?;
        let text = Query::parse(
            r#"folder="Summer 2024" (tag="a b"|tag="OR") name="8:00 \"x\"\\y.JPG (copy)" ext="jpg (copy)" size:<10 -hidden"#,
        )?;
        let path = r#"Summer 2024/猫/8:00 "x"\y.JPG (copy)"#;
        for query in [typed, text] {
            let tags = ["OR".to_owned()];
            assert!(query.matches(path, 9, &tags));
            assert!(!query.matches(path, 10, &tags));
            assert!(!query.matches(path, 9, &["a b".into(), "hidden".into()]));
            assert!(!query.matches(&path.replace("2024", "2024a"), 9, &tags));
            assert!(!query.matches(&path.replace("JPG", "jpg"), 9, &tags));
        }
        let folder = vec!["\\".repeat(1023); 15].join("/");
        let quoted = format!(r#"folder="{}""#, folder.replace('\\', "\\\\"));
        assert!(Query::parse(&quoted)?.matches(&format!("{folder}/one"), 1, &[]));
        Ok(())
    }

    #[test]
    fn modified_compares_days_in_utc_and_exact_instants_in_typed_filters() -> Result<()> {
        use std::time::{Duration, UNIX_EPOCH};
        let last = UNIX_EPOCH - Duration::from_secs(1);
        let first = UNIX_EPOCH + Duration::from_secs(86_399);
        let before = Query::parse("modified:=1969-12-31")?;
        let on = Query::parse("modified:1970-01-01")?;
        let exact = Query::from_filter(Filter::Modified(Comparison::Ge, first))?;
        assert!(before.matches_with_modified("a", 1, &[], Some(last)));
        assert!(!on.matches_with_modified("a", 1, &[], Some(last)));
        assert!(on.matches_with_modified("a", 1, &[], Some(UNIX_EPOCH)));
        assert!(on.matches_with_modified("a", 1, &[], Some(first)));
        assert!(!on.matches("a", 1, &[]));
        assert!(!exact.matches_with_modified("a", 1, &[], None));
        assert!(!exact.matches_with_modified("a", 1, &[], Some(UNIX_EPOCH)));
        assert!(exact.matches_with_modified("a", 1, &[], Some(first)));
        assert!(Query::parse("modified:>=2024-02-29").is_ok());
        for value in [
            "",
            "2023-02-29",
            "2020-1-1",
            "1970-09-00",
            "2024-01-01-",
            "+2024-01-01",
        ] {
            assert!(Query::parse(&format!("modified:{value}")).is_err());
        }
        Ok(())
    }

    #[test]
    fn typed_filter_bounds_and_invalid_fields() {
        for filter in [
            Filter::Any(&[]),
            Filter::All(&[]),
            Filter::Name("a/b"),
            Filter::Extension("x.y"),
            Filter::Folder("../a"),
            Filter::Tag(""),
        ] {
            assert!(matches!(
                Query::from_filter(filter),
                Err(Error::InvalidInput)
            ));
        }
        let large = vec![Filter::Tag("ok"); MAX_TOKENS];
        assert!(Query::from_filter(Filter::Any(&large[..MAX_TOKENS - 1])).is_ok());
        assert!(matches!(
            Query::from_filter(Filter::All(&large)),
            Err(Error::TooLarge)
        ));
        fn deep(filter: Filter<'_>, depth: usize) -> Result<Query> {
            if depth == 0 {
                Query::from_filter(filter)
            } else {
                deep(Filter::Not(&filter), depth - 1)
            }
        }
        assert!(deep(Filter::Tag("x"), MAX_DEPTH).is_ok());
        assert!(matches!(
            deep(Filter::Tag("x"), MAX_DEPTH + 1),
            Err(Error::TooLarge)
        ));
    }
}
