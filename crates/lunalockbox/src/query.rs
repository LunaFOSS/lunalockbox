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

/// Check a v2 literal tag without changing its spelling or Unicode representation.
/// Tags contain 1–256 UTF-8 bytes and no control characters. Spaces and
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

// The original dictionary grammar also defines an unquoted query word.
pub(crate) fn validate_v1_tag(tag: &str) -> Result<()> {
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

fn quoted(input: &str, separator: fn(char) -> bool) -> Result<(Zeroizing<String>, &str)> {
    // Bound the allocation before decoding so no growth frees unwiped text.
    let mut tag = Zeroizing::new(String::with_capacity(input.len().min(MAX_TAG_BYTES)));
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        let literal = match c {
            '"' => {
                let rest = chars.as_str();
                if !rest.is_empty() && !rest.starts_with(separator) {
                    return Err(Error::InvalidInput);
                }
                validate_tag(&tag)?;
                return Ok((tag, rest));
            }
            '\\' => match chars.next() {
                Some(c @ ('"' | '\\')) => c,
                _ => return Err(Error::InvalidInput),
            },
            c => c,
        };
        if tag.len() + literal.len_utf8() > MAX_TAG_BYTES {
            return Err(Error::TooLarge);
        }
        tag.push(literal);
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
            let (mut tag, rest) = quoted(body, char::is_whitespace)?;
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

#[derive(PartialEq)]
enum Token<'a> {
    Word(&'a str),
    Literal(Zeroizing<String>),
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
        if let Some(body) = input.strip_prefix(QUOTED) {
            let (tag, rest) = quoted(body, separator)?;
            tokens.push(Token::Literal(tag));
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
    /// Parse a nonempty expression. Prefix `-` negates the next term or group.
    /// Adjacent terms (or explicit `AND`) bind more tightly than `OR` or `|`.
    /// Parentheses override precedence, e.g. `(snow | ice) -night size:>=10MB`.
    ///
    /// Use `ext:pdf` for the final extension, `size:` with an optional `=`, `<`,
    /// `<=`, `>` or `>=` and an unsigned integer for file sizes. Units are bytes
    /// by default, or B, KB through TB and KiB through TiB, ignoring ASCII case.
    /// The `tag:` prefix treats the following tag literally, e.g. `tag:ext:pdf`.
    /// For any tag, including spaces or punctuation, use `tag="blue sky (day)"`.
    /// See [`parse_tag_list`] for the two supported escapes.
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
                    Literal(tag) => Predicate::Tag(tag),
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
            validate_v1_tag(ext)?;
            if ext.contains([':', '.', '/', '\\']) {
                return Err(Error::InvalidInput);
            }
            return Ok(Self::Extension(Zeroizing::new(ext.to_owned())));
        }
        let tag = word.strip_prefix("tag:").unwrap_or(word);
        validate_v1_tag(tag)?;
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
    fn v1_quote_and_backslash_tags_keep_their_meaning() {
        for spelling in [r#""rain""#, r"a\b", r#""unfinished"#] {
            validate_v1_tag(spelling).unwrap();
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
            assert!(matches!(validate_v1_tag(tag), Err(Error::InvalidInput)));
        }
        for tag in ["", "a\0", "a\tb", "abc\u{7f}", "\u{85}"] {
            assert!(matches!(validate_tag(tag), Err(Error::InvalidInput)));
            assert!(matches!(validate_v1_tag(tag), Err(Error::InvalidInput)));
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
}
