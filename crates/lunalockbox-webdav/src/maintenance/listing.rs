//! Accept a complete DAV multistatus with exactly the requested properties.
//! Inventory size and individual XML tokens are bounded independently.
use super::*;
use quick_xml::{
    events::Event,
    name::{Namespace, ResolveResult::Bound},
    reader::NsReader,
};
use std::io::{BufReader, Take};

pub(super) const MAX_BYTES: u64 = 32 * 1024 * 1024 * 1024;
const MAX_TOKEN: u64 = 64 * 1024;

enum Target {
    Collection,
    Object([u8; 32]),
    Control,
    Other,
}

// Match raw path segments. Resolving href with URL::join could silently
// normalize dot segments, switch origins, or conceal an encoded separator.
fn target(base: &Url, href: &str) -> Result<Target> {
    let origin = base
        .as_str()
        .strip_suffix(base.path())
        .ok_or(Error::InvalidInput)?;
    let path = href.strip_prefix(origin).unwrap_or(href);
    let base = base.path().strip_suffix('/').unwrap_or(base.path());
    let suffix = path.strip_prefix(base).ok_or(Error::Corrupt)?;
    if matches!(suffix, "" | "/") && !path.is_empty() {
        return Ok(Target::Collection);
    }
    let child = suffix.strip_prefix('/').ok_or(Error::Corrupt)?;
    let name = child.strip_suffix('/').unwrap_or(child);
    if matches!(name, "" | "." | "..")
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&c))
    {
        return Err(Error::Corrupt);
    }
    if name != PROBE && check_name(name).is_err() {
        return Ok(Target::Other);
    }
    if name != child {
        return Err(Error::Corrupt);
    }
    if matches!(name, HEAD | PROBE) {
        return Ok(Target::Control);
    }
    let mut id = [0; 32];
    hex::decode_to_slice(name, &mut id).map_err(|_| Error::Corrupt)?;
    Ok(Target::Object(id))
}

#[derive(PartialEq)]
enum Tag {
    Multi,
    Response,
    Href,
    Propstat,
    Prop,
    Status,
    Type,
    Collection,
    Length,
    Etag,
    End,
    Eof,
}

struct Xml<R: Read> {
    reader: NsReader<Take<BufReader<R>>>,
    buffer: Vec<u8>,
    text: String,
    start: Instant,
}

impl<R: Read> Xml<R> {
    fn new(input: R) -> Self {
        let mut reader = NsReader::from_reader(BufReader::new(input).take(0));
        reader.config_mut().expand_empty_elements = true;
        reader.config_mut().check_comments = true;
        Self {
            reader,
            buffer: Vec::new(),
            text: String::new(),
            start: Instant::now(),
        }
    }

    // Empty elements expand to start/end. The reader checks matching names,
    // while this small grammar enforces hierarchy, namespace and cardinality.
    fn token(&mut self) -> Result<Tag> {
        self.text.clear();
        loop {
            self.buffer.clear();
            let first = self.reader.buffer_position() == 0;
            self.reader.get_mut().set_limit(MAX_TOKEN + 1);
            let (ns, event) = self
                .reader
                .read_resolved_event_into(&mut self.buffer)
                .map_err(|_| Error::Corrupt)?;
            let dav = matches!(ns, Bound(Namespace("DAV:")));
            if self.reader.get_ref().limit() == 0 || self.reader.buffer_position() > MAX_BYTES {
                return Err(Error::TooLarge);
            }
            if self.start.elapsed() >= TIMEOUT {
                return Err(Error::Unavailable);
            }
            match event {
                Event::Decl(decl) if first => {
                    if decl.version().map_err(|_| Error::Corrupt)? != "1.0"
                        || decl
                            .encoding()
                            .transpose()
                            .map_err(|_| Error::Corrupt)?
                            .is_some_and(|s| !s.eq_ignore_ascii_case("utf-8"))
                    {
                        return Err(Error::Unsupported);
                    }
                }
                Event::Start(tag) if dav => {
                    for attribute in tag.attributes() {
                        if attribute
                            .map_err(|_| Error::Corrupt)?
                            .key
                            .as_namespace_binding()
                            .is_none()
                        {
                            return Err(Error::Corrupt);
                        }
                    }
                    return Ok(match tag.local_name().as_ref() {
                        "multistatus" => Tag::Multi,
                        "response" => Tag::Response,
                        "href" => Tag::Href,
                        "propstat" => Tag::Propstat,
                        "prop" => Tag::Prop,
                        "status" => Tag::Status,
                        "resourcetype" => Tag::Type,
                        "collection" => Tag::Collection,
                        "getcontentlength" => Tag::Length,
                        "getetag" => Tag::Etag,
                        _ => return Err(Error::Corrupt),
                    });
                }
                Event::Text(t) => self.text.push_str(&t),
                Event::GeneralRef(r) => {
                    if let Some(c) = r.resolve_char_ref().map_err(|_| Error::Corrupt)? {
                        self.text.push(c);
                    } else {
                        self.text.push_str(
                            quick_xml::escape::resolve_xml_entity(&r).ok_or(Error::Corrupt)?,
                        );
                    }
                }
                Event::End(_) if dav => return Ok(Tag::End),
                Event::Eof => return Ok(Tag::Eof),
                _ => return Err(Error::Corrupt),
            }
            if self.text.len() > MAX_TOKEN as usize {
                return Err(Error::TooLarge);
            }
        }
    }

    fn next(&mut self) -> Result<Tag> {
        let tag = self.token()?;
        if !self.text.trim_ascii().is_empty() {
            return Err(Error::Corrupt);
        }
        Ok(tag)
    }

    fn expect(&mut self, expected: Tag) -> Result<()> {
        if self.next()? != expected {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    fn value(&mut self) -> Result<&str> {
        if self.token()? != Tag::End {
            return Err(Error::Corrupt);
        }
        Ok(&self.text)
    }

    fn resource_type(&mut self) -> Result<bool> {
        match self.next()? {
            Tag::End => Ok(false),
            Tag::Collection => {
                self.expect(Tag::End)?;
                self.expect(Tag::End)?;
                Ok(true)
            }
            _ => Err(Error::Corrupt),
        }
    }

    fn properties(&mut self, object: bool) -> Result<(bool, Option<u64>, Option<Box<str>>)> {
        let (mut folder, mut size, mut tag) = (None, None, None);
        loop {
            match self.next()? {
                Tag::End => break,
                Tag::Propstat => self.expect(Tag::Prop)?,
                _ => return Err(Error::Corrupt),
            }
            let mut any = false;
            let mut missing_allowed = !object;
            loop {
                match self.next()? {
                    Tag::Type if folder.is_none() => {
                        missing_allowed = false;
                        folder = Some(self.resource_type()?);
                    }
                    Tag::Length if size.is_none() => {
                        let value = self.value()?;
                        if object && !value.bytes().all(|c| c.is_ascii_digit()) {
                            return Err(Error::Corrupt);
                        }
                        missing_allowed &= value.is_empty();
                        size = Some(if object {
                            value.parse().map_err(|_| Error::Corrupt)?
                        } else {
                            0
                        });
                    }
                    Tag::Etag if tag.is_none() => {
                        let value = self.value()?;
                        if object && strong_etag(value.as_bytes()).is_none() {
                            return Err(Error::ReadOnly);
                        }
                        missing_allowed &= value.is_empty();
                        tag = Some(Box::from(value));
                    }
                    Tag::End if any => break,
                    _ => return Err(Error::Corrupt),
                }
                any = true;
            }
            self.expect(Tag::Status)?;
            let mut status = self.value()?.split_ascii_whitespace();
            let protocol = status.next();
            let code = status.next();
            if !matches!(
                protocol,
                Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/2.0")
            ) || !(code == Some("200") || missing_allowed && code == Some("404"))
            {
                return Err(Error::Corrupt);
            }
            self.expect(Tag::End)?;
        }
        Ok((folder.ok_or(Error::Corrupt)?, size, tag))
    }
}

pub(super) fn read(
    input: impl Read,
    base: &Url,
    visit: &mut dyn FnMut([u8; 32], u64, Box<str>) -> Result<()>,
) -> Result<()> {
    let mut xml = Xml::new(input);
    xml.expect(Tag::Multi)?;
    let mut root = false;
    loop {
        match xml.next()? {
            Tag::End if root => return xml.expect(Tag::Eof),
            Tag::Response => xml.expect(Tag::Href)?,
            _ => return Err(Error::Corrupt),
        }
        let item = target(base, xml.value()?)?;
        let props = xml.properties(matches!(item, Target::Object(_)))?;
        match (item, props) {
            (Target::Collection, (true, _, _)) if !root => root = true,
            (Target::Object(id), (false, Some(n), Some(tag))) => visit(id, n, tag)?,
            (Target::Control, (false, _, _)) | (Target::Other, _) => (),
            _ => return Err(Error::Corrupt),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<D:multistatus xmlns:D="DAV:" xmlns="DAV:">
 <response>
  <href>/dav/Test%20Vault/</href>
  <propstat><prop><D:resourcetype><collection/></D:resourcetype></prop>
   <status>HTTP/1.1 200 OK</status></propstat>
  <propstat><prop><getcontentlength/></prop>
   <status>HTTP/1.1 404 Not Found</status></propstat>
 </response>
 <response>
  <href>https://example.org/dav/Test%20Vault/OBJECT</href>
  <propstat><prop>
   <resourcetype/>
   <getetag>&quot;a&amp;b&#34;</getetag>
   <getcontentlength>104</getcontentlength>
  </prop><status>HTTP/1.1 200 OK</status></propstat>
 </response>
</D:multistatus>"#;

    fn parse(xml: &str) -> Result<usize> {
        let mut n = 0;
        let base = Url::parse("https://example.org/dav/Test%20Vault").unwrap();
        read(xml.as_bytes(), &base, &mut |id, length, tag| {
            assert_eq!(id, [0xaa; 32]);
            assert_eq!(length, 104);
            assert_eq!(tag.as_ref(), "\"a&b\"");
            n += 1;
            Ok(())
        })?;
        Ok(n)
    }

    #[test]
    fn require_a_complete_inventory_and_a_single_strong_identity() {
        let xml = XML.replace("OBJECT", &"a".repeat(64));
        assert_eq!(parse(&xml).unwrap(), 1);
        for name in [HEAD, PROBE, "other"] {
            assert_eq!(parse(&XML.replace("OBJECT", name)).unwrap(), 0);
        }
        for invalid in [
            xml.replace("DAV:", "X:"),
            XML.replace("OBJECT", PROBE).replace(
                "<resourcetype/>",
                "<resourcetype><collection/></resourcetype>",
            ),
            xml.replace("HTTP/1.1 200 OK", "HTTP/1.1 423 Locked"),
            xml.replace("104", "-104"),
            xml.replace("104", "18446744073709551616"),
            xml.replace("&quot;", "W/&quot;"),
            xml.replace("&quot;", "&unknown;"),
            xml.replace("<getetag>", "<getetag></getetag><getetag>"),
            xml.replace(
                "<resourcetype/>",
                "<resourcetype><collection/></resourcetype>",
            ),
            xml.replace(
                "<resourcetype/>",
                "<resourcetype><redirectref/></resourcetype>",
            ),
            xml.replace("<resourcetype/>", ""),
            xml.replace("<resourcetype/>", "<resourcetype/><error/>"),
            xml.replace("<response>", "<response xml:base=\"/other/\">"),
            xml.replace("<D:multistatus", "<!DOCTYPE unsafe><D:multistatus"),
            xml.replace("a&amp;b", &"x".repeat(MAX_TOKEN as usize + 1)),
            xml.trim_end_matches("</D:multistatus>").into(),
            format!("{xml}x"),
        ] {
            assert!(parse(&invalid).is_err());
        }
    }

    #[test]
    fn hrefs_must_be_direct_children_of_the_configured_collection() {
        let name = "a".repeat(64);
        for path in [
            "//example.org/dav/Test%20Vault/",
            "https://other.example/dav/Test%20Vault/",
            "https://example.org.other.example/dav/Test%20Vault/",
            "/dav/Test%20Vault/other/../",
            "/dav/Test%20Vault2/",
            "/dav/Test%20Vault/%2f",
            "/dav/Test%20Vault/?",
            "/dav/Test%20Vault/#",
            "/dav/Test%20Vault//",
            "..",
        ] {
            let xml = XML.replace("https://example.org/dav/Test%20Vault/", path);
            assert!(parse(&xml.replace("OBJECT", &name)).is_err(), "{path}");
        }
        assert!(parse(&XML.replace("OBJECT", &format!("{name}/"))).is_err());
    }
}
