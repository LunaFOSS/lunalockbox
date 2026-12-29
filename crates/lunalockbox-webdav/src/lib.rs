//! HTTPS WebDAV storage for LunaLockbox ciphertext.
#![forbid(unsafe_code)]

use lunalockbox::{
    Error, Result,
    store::{HEAD, HEAD_LIMIT, Revision, Store, check_name},
};
use reqwest::blocking::{Client, ClientBuilder, RequestBuilder, Response};
use reqwest::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE, ETAG, HeaderMap,
    HeaderValue, IF_MATCH, IF_NONE_MATCH,
};
use reqwest::{Method, StatusCode, Url};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

mod maintenance;

const TIMEOUT: Duration = Duration::from_secs(90);
// A dedicated, public adapter marker. It is never a vault object.
const PROBE: &str = ".llb-conditions";
const PROBE_BYTES: &[u8] = b"LunaLockbox conditional PUT check\n";

/// Ciphertext storage in an existing HTTPS WebDAV collection.
///
/// Read-only by default. [Enable writes](WebDav::allow_writes) only on a
/// deployment with strong ETags, atomic conditional PUT and read-after-write
/// consistency. Before the first write a client checks both conditions on
/// a dedicated marker. This check cannot establish atomicity under contention.
/// A failed write can leave unreferenced encrypted objects in the collection.
///
/// Cleanup additionally requires Depth 1 PROPFIND and atomic If-Match
/// DELETE. Before deleting objects, the adapter also tests a stale condition
/// against its own marker. An unqualified server may delete the marker.
///
/// This blocking client disables redirects, proxies and request retries. After
/// an uncertain write, reopen and inspect the vault before making another change.
/// Hosts must keep HTTP wire logging and request tracing disabled. They can
/// expose credentials, collection URLs and object identifiers.
pub struct WebDav {
    base: Url,
    client: Client,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    writes_allowed: bool,
    conditions_verified: AtomicBool,
    delete_verified: AtomicBool,
}

fn client_builder(ca: Option<CertificateDer<'_>>) -> Result<ClientBuilder> {
    // Keep trust and the crypto provider local to this client. A supplied CA
    // replaces the public roots, even when the host has its own TLS defaults.
    let roots = if let Some(ca) = ca {
        let mut roots = RootCertStore::empty();
        roots.add(ca).map_err(|_| Error::InvalidInput)?;
        roots
    } else {
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()
    };
    let mut tls =
        ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::Unsupported)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Client::builder()
        .tls_backend_preconfigured(tls)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .referer(false)
        .connect_timeout(Duration::from_secs(10))
        .timeout(TIMEOUT))
}

impl WebDav {
    /// Use HTTP Basic credentials, or pass two empty strings for anonymous access.
    /// The collection URL must exclude credentials, query parameters and fragments.
    pub fn new(url: &str, username: &str, password: &str) -> Result<Self> {
        Self::build(url, username, password, None)
    }

    /// Trust only the supplied CA certificate for this connection. Obtain the
    /// certificate independently and supply exactly one PEM block up to 64 KiB.
    /// HTTPS, certificate chain verification and hostname checks remain required.
    pub fn with_ca_pem(url: &str, username: &str, password: &str, pem: &[u8]) -> Result<Self> {
        if pem.len() > 64 * 1024 {
            return Err(Error::TooLarge);
        }
        let pem = pem.trim_ascii();
        // PEM readers may silently skip unrelated sections, including private keys.
        let payload = pem
            .strip_prefix(b"-----BEGIN CERTIFICATE-----")
            .and_then(|p| p.strip_suffix(b"-----END CERTIFICATE-----"))
            .ok_or(Error::InvalidInput)?;
        if payload.contains(&b'-') {
            return Err(Error::InvalidInput);
        }
        let ca = CertificateDer::from_pem_slice(pem).map_err(|_| Error::InvalidInput)?;
        Self::build(url, username, password, Some(ca))
    }

    /// Validate the collection URL before prompting for credentials. No connection is made.
    pub fn validate_url(url: &str) -> Result<()> {
        Self::collection_url(url).map(|_| ())
    }

    /// Opt in after checking the deployment's conditional writes under contention.
    /// The marker probes and per-object checks still apply. They cannot prevent
    /// lost updates if the server accepts two changes to the same revision.
    #[must_use]
    pub fn allow_writes(mut self) -> Self {
        self.writes_allowed = true;
        self
    }

    fn collection_url(url: &str) -> Result<Url> {
        let base = Url::parse(url).map_err(|_| Error::InvalidInput)?;
        let (scheme, rest) = url.split_once("://").ok_or(Error::InvalidInput)?;
        let authority = rest.split('/').next().unwrap_or_default();
        if !scheme.eq_ignore_ascii_case("https")
            || base.scheme() != "https"
            || !base.has_host()
            || url.trim() != url
            || url.contains('\\')
            || url.chars().any(char::is_control)
            || authority.is_empty()
            || authority.contains('@')
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(Error::InvalidInput);
        }
        Ok(base)
    }

    fn build(
        url: &str,
        username: &str,
        password: &str,
        ca: Option<CertificateDer<'_>>,
    ) -> Result<Self> {
        let base = Self::collection_url(url)?;
        if username.contains(':')
            || username
                .chars()
                .chain(password.chars())
                .any(char::is_control)
            || (username.is_empty() && !password.is_empty())
        {
            return Err(Error::InvalidInput);
        }
        let client = client_builder(ca)?
            .https_only(true)
            .build()
            .map_err(|error| {
                if error.is_builder() {
                    Error::InvalidInput
                } else {
                    Error::Unavailable
                }
            })?;
        Ok(Self {
            base,
            client,
            username: Zeroizing::new(username.to_owned()),
            password: Zeroizing::new(password.to_owned()),
            writes_allowed: false,
            conditions_verified: AtomicBool::new(false),
            delete_verified: AtomicBool::new(false),
        })
    }

    fn request(&self, method: Method, name: &str) -> Result<RequestBuilder> {
        // Store entry points validate caller-supplied names. The adapter
        // itself also uses its reserved, fixed probe path.
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| Error::InvalidInput)?
            .pop_if_empty()
            .push(name);
        let mut request = self
            .client
            .request(method, url)
            .header(ACCEPT_ENCODING, "identity")
            .header(CACHE_CONTROL, "no-cache, no-store, no-transform");
        if !self.username.is_empty() {
            request = request.basic_auth(self.username.as_str(), Some(self.password.as_str()));
        }
        Ok(request)
    }

    fn get(&self, name: &str) -> Result<Response> {
        self.request(Method::GET, name)?
            .send()
            .map_err(|_| Error::Unavailable)
    }

    fn require_absent(&self, name: &str) -> Result<()> {
        match self.get(name)?.status() {
            StatusCode::NOT_FOUND => Ok(()),
            StatusCode::OK => Err(Error::Conflict),
            _ => Err(Error::Unavailable),
        }
    }

    fn conditional_put(
        &self,
        name: &str,
        expected: Option<&HeaderValue>,
        bytes: &[u8],
    ) -> Result<RequestBuilder> {
        let request = self
            .request(Method::PUT, name)?
            .header(CONTENT_TYPE, "application/octet-stream");
        let request = match expected {
            Some(tag) => request.header(IF_MATCH, tag),
            None => request.header(IF_NONE_MATCH, "*"),
        };
        Ok(request.body(bytes.to_vec()))
    }

    fn verify_object(
        response: Response,
        bytes: &[u8],
        written: Option<HeaderValue>,
    ) -> Result<HeaderValue> {
        let tag = etag(response.headers()).ok_or(Error::ReadOnly)?;
        if body(response, bytes.len())? != bytes || written.is_some_and(|value| value != tag) {
            return Err(Error::Corrupt);
        }
        Ok(tag)
    }

    fn check_conditions(&self) -> Result<()> {
        if self.conditions_verified.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Creation, metadata edits and empty-file imports may have no
        // staged chunks. Never probe a live head or a caller's object.
        let response = self.get(PROBE)?;
        let actual = match response.status() {
            StatusCode::NOT_FOUND => {
                drop(response);
                self.put_verified(PROBE, None, PROBE_BYTES)?
            }
            StatusCode::OK => Self::verify_object(response, PROBE_BYTES, None)?,
            _ => return Err(Error::Unavailable),
        };
        // Always submit the identical, verified bytes even if a server
        // ignores a condition. Both preconditions must be rejected.
        let wrong = HeaderValue::from_static(if actual == "\"0\"" { "\"1\"" } else { "\"0\"" });
        for condition in [None, Some(&wrong)] {
            let response = self
                .conditional_put(PROBE, condition, PROBE_BYTES)?
                .send()
                .map_err(|_| Error::Unavailable)?;
            if response.status() != StatusCode::PRECONDITION_FAILED {
                return Err(Error::ReadOnly);
            }
        }
        Self::verify_object(self.get(PROBE)?, PROBE_BYTES, Some(actual))?;
        self.conditions_verified.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn put_verified(
        &self,
        name: &str,
        expected: Option<&HeaderValue>,
        bytes: &[u8],
    ) -> Result<HeaderValue> {
        // A lost reply or failed read-back of the head may hide a commit.
        // For an immutable upload we can report the underlying error.
        let uncertain = |error| {
            if name == HEAD {
                Error::CommitUncertain
            } else {
                error
            }
        };
        let response = self
            .conditional_put(name, expected, bytes)?
            .send()
            .map_err(|_| uncertain(Error::Unavailable))?;
        match response.status() {
            StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT | StatusCode::LOCKED => {
                return Err(Error::Conflict);
            }
            StatusCode::UNAUTHORIZED => return Err(Error::Unavailable),
            StatusCode::FORBIDDEN | StatusCode::METHOD_NOT_ALLOWED => return Err(Error::ReadOnly),
            StatusCode::CREATED if expected.is_none() => {}
            StatusCode::OK | StatusCode::NO_CONTENT if expected.is_some() => {}
            _ => return Err(uncertain(Error::Unavailable)),
        }
        let written = if response.headers().contains_key(ETAG) {
            Some(etag(response.headers()).ok_or_else(|| uncertain(Error::ReadOnly))?)
        } else {
            None
        };
        drop(response);
        self.get(name)
            .and_then(|response| Self::verify_object(response, bytes, written))
            .map_err(uncertain)
    }
}

// A revision must be exactly one quoted opaque tag. In particular, never
// send a wildcard, a list of alternatives, or a weak validator as If-Match.
fn strong_etag(bytes: &[u8]) -> Option<HeaderValue> {
    let tag = bytes.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if bytes.len() > 4096 || tag.iter().any(|c| matches!(c, 0..=32 | b'"' | 127)) {
        return None;
    }
    HeaderValue::from_bytes(bytes).ok()
}

fn etag(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut values = headers.get_all(ETAG).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    strong_etag(value.as_bytes())
}

fn check_response(response: &Response, limit: u64) -> Result<()> {
    let headers = response.headers();
    if headers.contains_key(CONTENT_RANGE)
        || headers
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(Error::Unsupported);
    }
    if response.content_length().is_some_and(|n| n > limit) {
        return Err(Error::TooLarge);
    }
    Ok(())
}

fn body(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    if response.status() != StatusCode::OK {
        return Err(Error::Unavailable);
    }
    check_response(&response, limit as u64)?;
    let started = Instant::now();
    let mut bytes = Vec::new();
    let mut chunk = [0; 16 * 1024];
    loop {
        if started.elapsed() >= TIMEOUT {
            return Err(Error::Unavailable);
        }
        let remaining = limit - bytes.len();
        let take = remaining.saturating_add(1).min(chunk.len());
        let n = response
            .read(&mut chunk[..take])
            .map_err(|_| Error::Unavailable)?;
        if n == 0 {
            return Ok(bytes);
        }
        if n > remaining {
            return Err(Error::TooLarge);
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
}

impl Store for WebDav {
    fn prepare_create(&self) -> Result<()> {
        self.prepare_update()?;
        self.require_absent(HEAD)
    }

    fn prepare_update(&self) -> Result<()> {
        if self.writes_allowed {
            Ok(())
        } else {
            Err(Error::ReadOnly)
        }
    }

    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        check_name(name)?;
        if name == HEAD {
            return self.head(limit).map(|(bytes, _)| bytes);
        }
        body(self.get(name)?, limit)
    }

    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        let response = self.get(HEAD)?;
        let revision = if self.writes_allowed
            && let Some(tag) = etag(response.headers())
        {
            Revision(tag.as_bytes().to_vec())
        } else {
            Revision::read_only()
        };
        Ok((body(response, limit.min(HEAD_LIMIT))?, revision))
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
        check_name(name)?;
        if name == HEAD {
            return Err(Error::InvalidInput);
        }
        self.prepare_update()?;
        if !self.conditions_verified.load(Ordering::Relaxed) {
            self.require_absent(name)?;
        }
        self.check_conditions()?;
        self.put_verified(name, None, bytes)?;
        Ok(())
    }

    fn publish(&self, expected: Option<&Revision>, bytes: &[u8]) -> Result<Revision> {
        if bytes.len() > HEAD_LIMIT {
            return Err(Error::TooLarge);
        }
        self.prepare_update()?;
        // Catch a stale session or missing validator before attempting any head write.
        let condition = if let Some(old) = expected {
            let tag = strong_etag(&old.0).ok_or(Error::ReadOnly)?;
            let (_, current) = self.head(HEAD_LIMIT)?;
            if !current.is_writable() {
                return Err(Error::ReadOnly);
            }
            if &current != old {
                return Err(Error::Conflict);
            }
            Some(tag)
        } else {
            self.require_absent(HEAD)?;
            None
        };
        self.check_conditions()?;
        let tag = self.put_verified(HEAD, condition.as_ref(), bytes)?;
        let revision = Revision(tag.as_bytes().to_vec());
        if expected == Some(&revision) {
            return Err(Error::CommitUncertain);
        }
        Ok(revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lunalockbox::store::MaintenanceStore;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    const OLD: &str = "200 OK\r\nETag: \"a\"\r\n\r\nold";
    const NEW: &str = "200 OK\r\nETag: \"b\"\r\n\r\nnew";
    const MISSING: &str = "404 Not Found\r\n\r\n";
    const CREATED: &str = "201 Created\r\n\r\n";
    const UPDATED: &str = "204 No Content\r\nETag: \"b\"\r\n\r\n";
    const REJECTED: &str = "412 Precondition Failed\r\n\r\n";

    // Only the loopback mock uses HTTP. An empty reply simulates a dropped connection.
    fn mock<const N: usize>(replies: [&'static str; N]) -> (WebDav, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let dav = WebDav {
            base: Url::parse(&format!("http://{address}/remote/My%20vault/")).unwrap(),
            client: client_builder(None).unwrap().build().unwrap(),
            username: Zeroizing::new("user".into()),
            password: Zeroizing::new("pass".into()),
            writes_allowed: true,
            conditions_verified: AtomicBool::new(false),
            delete_verified: AtomicBool::new(false),
        };
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in replies {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => panic!("missing mock request: {e}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut input = BufReader::new(&stream);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert!(input.read_line(&mut request).unwrap() > 0);
                }
                let size = request
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |n| n.parse().unwrap());
                input.take(size).read_to_string(&mut request).unwrap();
                requests.push(request);
                if !reply.is_empty() {
                    write!(
                        stream,
                        "HTTP/1.1 {}\r\nConnection: close\r\n{}",
                        reply.lines().next().unwrap(),
                        reply.split_once("\r\n").unwrap().1
                    )
                    .unwrap();
                }
            }
            requests
        });
        (dav, server)
    }

    fn previous() -> Revision {
        Revision(b"\"a\"".to_vec())
    }

    fn verified<const N: usize>(replies: [&'static str; N]) -> (WebDav, JoinHandle<Vec<String>>) {
        let (dav, server) = mock(replies);
        dav.conditions_verified.store(true, Ordering::Relaxed);
        (dav, server)
    }

    #[test]
    fn default_access_refuses_all_mutations_even_with_a_strong_tag() {
        let (mock, server) = mock([OLD]);
        let mut dav = WebDav::new("https://example.invalid/dav", "", "").unwrap();
        dav.base = mock.base;
        dav.client = mock.client;
        let (bytes, revision) = dav.head(HEAD_LIMIT).unwrap();
        assert_eq!(bytes, b"old");
        assert!(!revision.is_writable());
        assert!(matches!(dav.prepare_create(), Err(Error::ReadOnly)));
        assert!(matches!(dav.prepare_update(), Err(Error::ReadOnly)));
        assert!(matches!(
            dav.create(&"a".repeat(64), b"data"),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(dav.publish(None, b"new"), Err(Error::ReadOnly)));
        assert!(matches!(
            dav.publish(Some(&previous()), b"new"),
            Err(Error::ReadOnly)
        ));
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /remote/My%20vault/head.llb "));
        assert!(dav.allow_writes().prepare_update().is_ok());
    }

    #[test]
    fn rejects_non_https_and_ambiguous_destinations() {
        for url in [
            "http://localhost/",
            "https:/foo",
            "https:///foo",
            "https:/foo/path://elsewhere",
            "https://user@foo/",
            "https://foo/?arg",
            "https://foo/#frag",
            "https://u:p@foo/",
            "https://foo\\bar",
        ] {
            assert!(matches!(WebDav::new(url, "", ""), Err(Error::InvalidInput)));
        }
        let dav = WebDav::new("https://example.invalid/dav", "", "").unwrap();
        assert!(matches!(
            dav.read("../head.llb", 1),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(dav.create(HEAD, b""), Err(Error::InvalidInput)));
        assert!(matches!(dav.create(PROBE, b""), Err(Error::InvalidInput)));
        assert!(matches!(dav.read(PROBE, 512), Err(Error::InvalidInput)));
        let request = dav.request(Method::GET, HEAD).unwrap().build().unwrap();
        assert_eq!(
            request.url().as_str(),
            "https://example.invalid/dav/head.llb"
        );
        assert!(!request.headers().contains_key("authorization"));
    }

    #[test]
    fn custom_trust_requires_one_pem_certificate_and_https() {
        const CA: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBZDCCAQmgAwIBAgIBATAKBggqhkjOPQQDAjAZMRcwFQYDVQQDDA5XZWJEQVYg
dGVzdCBDQTAeFw0yNjEyMjcwNTM0MjdaFw00NjEyMjIwNTM0MjdaMBkxFzAVBgNV
BAMMDldlYkRBViB0ZXN0IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEL35E
VLqdx7vZ+qJD2M0b/FJHPgEwTcrPr5yLwmEvrCTTj100UC7J/PXnOBhzAY9g0MAk
RZZIf+aQ1DyZqqNm8qNCMEAwHQYDVR0OBBYEFG9rFso8FcModYZ54ObJsru0xriC
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0kA
MEYCIQDBLAtQMvqQCXwYwMmMJ6j6Mn1pdSUiPfbhEmmP51QHswIhAIiyqygSQJLW
5NfusjwnPKradOLyCk7eFFsYMtXM5zlR
-----END CERTIFICATE-----\n";
        let build = |pem: &[u8]| WebDav::with_ca_pem("https://example.invalid/dav", "", "", pem);
        build(CA).unwrap();
        assert!(matches!(build(b""), Err(Error::InvalidInput)));
        assert!(matches!(
            build(&[CA, CA].concat()),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            build(&[CA, b"-----BEGIN PRIVATE KEY-----"].concat()),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            build(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(build(&vec![0; 65537]), Err(Error::TooLarge)));
        assert!(matches!(
            WebDav::with_ca_pem("http://localhost/", "", "", CA),
            Err(Error::InvalidInput)
        ));
    }

    #[test]
    fn reads_without_a_single_strong_tag_cannot_be_used_for_writes() {
        let (dav, server) = verified([
            "200 OK\r\n\r\nold",
            "200 OK\r\nETag: W/\"a\"\r\n\r\nold",
            "200 OK\r\nETag: \"a\", \"b\"\r\n\r\nold",
            "200 OK\r\nETag: *\r\n\r\nold",
            "200 OK\r\nETag: \"a\"\r\nETag: \"b\"\r\n\r\nold",
        ]);
        for _ in 0..5 {
            let (bytes, revision) = dav.head(3).unwrap();
            assert_eq!(bytes, b"old");
            assert!(matches!(
                dav.publish(Some(&revision), b"new"),
                Err(Error::ReadOnly)
            ));
        }
        assert!(server.join().unwrap().iter().all(|r| r.starts_with("GET ")));
    }

    #[test]
    fn creates_and_updates_conditionally_then_verifies_each_publication() {
        let (dav, server) = verified([MISSING, CREATED, OLD, OLD, UPDATED, NEW]);
        let first = dav.publish(None, b"old").unwrap();
        assert_eq!(first.0, b"\"a\"");
        let next = dav.publish(Some(&first), b"new").unwrap();
        assert_eq!(next.0, b"\"b\"");
        let requests = server.join().unwrap();
        for request in &requests {
            assert!(request.contains(" /remote/My%20vault/head.llb HTTP/1.1"));
            assert!(request.contains("authorization: Basic dXNlcjpwYXNz\r\n"));
        }
        assert!(requests[1].contains("if-none-match: *\r\n"));
        assert!(requests[1].ends_with("\r\n\r\nold"));
        assert!(requests[4].contains("if-match: \"a\"\r\n"));
        assert!(requests[4].ends_with("\r\n\r\nnew"));
    }

    #[test]
    fn detects_stale_revision_before_put_and_during_put() {
        let (dav, server) = verified([OLD, OLD, OLD, UPDATED, NEW, NEW, NEW, REJECTED]);
        let (_, first) = dav.head(HEAD_LIMIT).unwrap();
        let (_, second) = dav.head(HEAD_LIMIT).unwrap();
        assert!(first == second);
        let next = dav.publish(Some(&first), b"new").unwrap();
        for revision in [second, next] {
            assert!(matches!(
                dav.publish(Some(&revision), b"other"),
                Err(Error::Conflict)
            ));
        }
        let requests = server.join().unwrap();
        let mut puts = requests.iter().filter(|r| r.starts_with("PUT "));
        assert!(puts.next().unwrap().contains("if-match: \"a\"\r\n"));
        assert!(puts.next().unwrap().contains("if-match: \"b\"\r\n"));
        assert!(puts.next().is_none());
    }

    #[test]
    fn identical_head_with_an_unchanged_revision_is_never_reported_as_committed() {
        let (dav, server) = verified([OLD, "204 No Content\r\n\r\n", OLD]);
        assert!(matches!(
            dav.publish(Some(&previous()), b"old"),
            Err(Error::CommitUncertain)
        ));
        let requests = server.join().unwrap();
        assert!(requests[1].starts_with("PUT "));
        assert!(requests[1].ends_with("\r\n\r\nold"));
        assert!(requests[2].starts_with("GET "));
    }

    #[test]
    fn preflight_never_replaces_an_existing_or_unversioned_head() {
        let (dav, server) = verified([OLD, "200 OK\r\nETag: W/\"a\"\r\n\r\nold"]);
        assert!(matches!(dav.publish(None, b"new"), Err(Error::Conflict)));
        assert!(matches!(
            dav.publish(Some(&previous()), b"new"),
            Err(Error::ReadOnly)
        ));
        assert!(server.join().unwrap().iter().all(|r| r.starts_with("GET ")));
    }

    #[test]
    fn lost_reply_or_unverifiable_publication_is_uncertain() {
        let (dav, server) = verified([
            OLD,
            "",
            OLD,
            UPDATED,
            "200 OK\r\nETag: \"b\"\r\n\r\nnew-with-trailing-data",
            OLD,
            UPDATED,
            "200 OK\r\nETag: \"b\"\r\n\r\nbad",
            OLD,
            UPDATED,
            "200 OK\r\nETag: \"c\"\r\n\r\nnew",
            OLD,
            UPDATED,
            "200 OK\r\n\r\nnew",
            OLD,
            UPDATED,
            "",
        ]);
        for _ in 0..6 {
            assert!(matches!(
                dav.publish(Some(&previous()), b"new"),
                Err(Error::CommitUncertain)
            ));
        }
        assert_eq!(
            server
                .join()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with("PUT "))
                .count(),
            6
        );
    }

    #[test]
    fn ambiguous_put_status_or_validator_is_never_followed_or_retried() {
        let (dav, server) = verified([
            OLD,
            "307 Temporary Redirect\r\nLocation: /other\r\n\r\n",
            OLD,
            "503 Service Unavailable\r\nRetry-After: 0\r\n\r\n",
            OLD,
            "202 Accepted\r\n\r\n",
            OLD,
            "204 No Content\r\nETag: W/\"b\"\r\n\r\n",
            OLD,
            "204 No Content\r\nETag: \"b\"\r\nETag: \"c\"\r\n\r\n",
        ]);
        for _ in 0..5 {
            assert!(matches!(
                dav.publish(Some(&previous()), b"new"),
                Err(Error::CommitUncertain)
            ));
        }
        for [get, put] in server.join().unwrap().as_chunks::<2>().0 {
            assert!(get.starts_with("GET /remote/My%20vault/head.llb "));
            assert!(put.starts_with("PUT /remote/My%20vault/head.llb "));
        }
    }

    #[test]
    fn verifies_immutable_ciphertext_and_rejects_replacement() {
        let name = "a".repeat(64);
        let (dav, server) = verified([CREATED, NEW, CREATED, OLD, REJECTED]);
        dav.create(&name, b"new").unwrap();
        assert!(matches!(dav.create(&name, b"new"), Err(Error::Corrupt)));
        assert!(matches!(dav.create(&name, b"new"), Err(Error::Conflict)));
        let requests = server.join().unwrap();
        for request in requests.iter().filter(|r| r.starts_with("PUT ")) {
            assert!(request.contains("if-none-match: *\r\n"));
        }
    }

    #[test]
    fn every_immutable_upload_requires_a_strong_readback_tag() {
        let (dav, server) = verified([
            CREATED,
            "200 OK\r\n\r\nnew",
            CREATED,
            "200 OK\r\nETag: W/\"b\"\r\n\r\nnew",
            CREATED,
            "200 OK\r\nETag: \"a\"\r\nETag: \"b\"\r\n\r\nnew",
            "201 Created\r\nETag: \"b\"\r\n\r\n",
            NEW,
        ]);
        for name in ["a", "b", "c"] {
            assert!(matches!(
                dav.create(&name.repeat(64), b"new"),
                Err(Error::ReadOnly)
            ));
        }
        dav.create(&"d".repeat(64), b"new").unwrap();
        let requests = server.join().unwrap();
        for [put, get] in requests.as_chunks::<2>().0 {
            assert!(put.starts_with("PUT "));
            assert!(get.starts_with("GET "));
        }
    }

    const MARKER: &str = "200 OK\r\nETag: \"0\"\r\n\r\nLunaLockbox conditional PUT check\n";

    #[test]
    fn deletion_probes_the_marker_and_never_drops_the_object_condition() {
        let (mut dav, server) = verified([
            MARKER,
            REJECTED,
            MARKER,
            UPDATED,
            REJECTED,
            MISSING,
            "200 OK\r\nContent-Length: 1000\r\n\r\nincomplete",
            "",
        ]);
        let id = [0xab; 32];
        let tag = Box::from("\"a\"");
        dav.writes_allowed = false;
        assert!(matches!(dav.delete_object(&id, &tag), Err(Error::ReadOnly)));
        dav.writes_allowed = true;
        for invalid in ["*", "W/\"a\"", "\"a\", \"b\""] {
            assert!(dav.delete_object(&id, &Box::from(invalid)).is_err());
        }
        dav.delete_object(&id, &tag).unwrap();
        for _ in 0..4 {
            assert!(dav.delete_object(&id, &tag).is_err());
        }
        let requests = server.join().unwrap();
        assert!(requests[1].starts_with("DELETE /remote/My%20vault/.llb-conditions "));
        assert!(requests[1].contains("if-match: \"1\"\r\n"));
        for request in &requests[3..] {
            assert!(
                request.starts_with(&format!("DELETE /remote/My%20vault/{} ", hex::encode(id)))
            );
            assert!(request.contains("if-match: \"a\"\r\n"));
        }
    }

    #[test]
    fn ignored_conditions_stop_before_any_user_deletion() {
        let (dav, server) = verified([MARKER, UPDATED]);
        assert!(matches!(
            dav.delete_object(&[9; 32], &Box::from("\"tag\"")),
            Err(Error::ReadOnly)
        ));
        assert!(server.join().unwrap().iter().all(|r| r.contains(PROBE)));
        assert!(!dav.delete_verified.load(Ordering::Relaxed));
    }

    #[test]
    fn propfind_is_depth_one_and_rejects_partial_and_redirected_inventory() {
        let (dav, server) = mock([
            "207 Multi-Status\r\nContent-Range: bytes 0-1/10\r\n\r\nxx",
            "302 Found\r\nLocation: /other\r\n\r\n",
            "207 Multi-Status\r\nContent-Length: 999999999999\r\n\r\n",
            "207 Multi-Status\r\n\r\n<multistatus xmlns=\"DAV:\">",
        ]);
        for _ in 0..4 {
            assert!(dav.visit_objects(&mut |_, _, _| panic!()).is_err());
        }
        for req in server.join().unwrap() {
            assert!(req.starts_with("PROPFIND /remote/My%20vault/ "));
            assert!(req.contains("depth: 1\r\n"));
        }
    }

    #[test]
    fn probes_once_before_initial_head_even_without_chunks() {
        let (dav, server) = mock([
            MISSING, MISSING, MISSING, CREATED, MARKER, REJECTED, REJECTED, MARKER, CREATED, OLD,
            CREATED, NEW, OLD, UPDATED, NEW,
        ]);
        dav.prepare_create().unwrap();
        let first = dav.publish(None, b"old").unwrap();
        dav.create(&"a".repeat(64), b"new").unwrap();
        dav.publish(Some(&first), b"new").unwrap();
        let requests = server.join().unwrap();
        for i in [3, 5, 6] {
            assert!(requests[i].starts_with("PUT /remote/My%20vault/.llb-conditions "));
            assert!(requests[i].as_bytes().ends_with(PROBE_BYTES));
        }
        assert!(requests[3].contains("if-none-match: *\r\n"));
        assert!(requests[5].contains("if-none-match: *\r\n"));
        assert!(requests[6].contains("if-match: \"1\"\r\n"));
        assert!(requests[8].starts_with("PUT /remote/My%20vault/head.llb "));
        assert!(requests[8..].iter().all(|r| !r.contains(PROBE)));
    }

    #[test]
    fn existing_marker_permits_metadata_only_update() {
        let (dav, server) = mock([OLD, MARKER, REJECTED, REJECTED, MARKER, UPDATED, NEW]);
        dav.publish(Some(&previous()), b"new").unwrap();
        let requests = server.join().unwrap();
        assert!(requests[2].contains("if-none-match: *\r\n"));
        assert!(requests[3].contains("if-match: \"1\"\r\n"));
        assert!(requests[5].contains("if-match: \"a\"\r\n"));
        assert!(requests[5].starts_with("PUT /remote/My%20vault/head.llb "));
    }

    #[test]
    fn ignored_conditions_or_unverifiable_marker_stop_before_any_vault_put() {
        fn check<const N: usize>(replies: [&'static str; N]) {
            let (dav, server) = mock(replies);
            assert!(dav.publish(None, b"head").is_err());
            assert!(!dav.conditions_verified.load(Ordering::Relaxed));
            for request in server
                .join()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with("PUT "))
            {
                assert!(request.starts_with("PUT /remote/My%20vault/.llb-conditions "));
                assert!(request.as_bytes().ends_with(PROBE_BYTES));
            }
        }
        check([MISSING, MARKER, UPDATED]);
        check([MISSING, MARKER, REJECTED, UPDATED]);
        check([MISSING, MARKER, REJECTED, REJECTED, ""]);
        check([MISSING, MARKER, REJECTED, REJECTED, NEW]);
        check([
            MISSING,
            MARKER,
            REJECTED,
            REJECTED,
            "200 OK\r\nETag: \"stale\"\r\n\r\nLunaLockbox conditional PUT check\n",
        ]);
        check([MISSING, MISSING, "201 Created\r\nETag: W/\"b\"\r\n\r\n"]);
        check([
            MISSING,
            MISSING,
            "201 Created\r\nETag: \"b\"\r\n\r\n",
            MARKER,
        ]);
        check([
            MISSING,
            MISSING,
            CREATED,
            "200 OK\r\n\r\nLunaLockbox conditional PUT check\n",
        ]);
        check([MISSING, MISSING, REJECTED]);
    }

    #[test]
    fn foreign_or_unversioned_markers_are_never_touched() {
        for marker in [
            OLD,
            "200 OK\r\nETag: \"a\"\r\n\r\nLunaLockbox conditional PUT check\n!",
            "200 OK\r\nETag: W/\"a\"\r\n\r\nLunaLockbox conditional PUT check\n",
            "200 OK\r\n\r\nLunaLockbox conditional PUT check\n",
            "403 Forbidden\r\n\r\n",
        ] {
            let (dav, server) = mock([MISSING, marker]);
            assert!(dav.create(&"a".repeat(64), b"new").is_err());
            assert!(server.join().unwrap().iter().all(|r| r.starts_with("GET ")));
        }
    }

    #[test]
    fn initial_checks_never_probe_existing_objects() {
        let (dav, server) = mock([OLD, OLD]);
        assert!(matches!(dav.prepare_create(), Err(Error::Conflict)));
        assert!(matches!(
            dav.create(&"a".repeat(64), b"new"),
            Err(Error::Conflict)
        ));
        assert!(server.join().unwrap().iter().all(|r| r.starts_with("GET ")));
    }

    #[test]
    fn bounds_reads_with_or_without_content_length_and_rejects_redirects() {
        let (dav, server) = mock([
            "200 OK\r\nContent-Length: 9999999\r\n\r\n",
            "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n",
            "302 Found\r\nLocation: /elsewhere\r\n\r\n",
            "200 OK\r\nContent-Range: bytes 0-2/9\r\n\r\nbad",
        ]);
        assert!(matches!(dav.read(HEAD, 3), Err(Error::TooLarge)));
        assert!(matches!(dav.read(HEAD, 3), Err(Error::TooLarge)));
        assert!(matches!(dav.read(HEAD, 3), Err(Error::Unavailable)));
        assert!(matches!(dav.read(HEAD, 3), Err(Error::Unsupported)));
        assert_eq!(server.join().unwrap().len(), 4);
    }

    #[test]
    fn both_head_read_paths_apply_the_smaller_limit_before_reading() {
        const LARGE: &str = "200 OK\r\nContent-Length: 33554432\r\n\r\n";
        let (dav, server) = mock([LARGE, LARGE, NEW, NEW]);
        assert!(matches!(
            dav.publish(None, &vec![0; HEAD_LIMIT + 1]),
            Err(Error::TooLarge)
        ));
        assert!(matches!(dav.read(HEAD, usize::MAX), Err(Error::TooLarge)));
        assert!(matches!(dav.head(usize::MAX), Err(Error::TooLarge)));
        assert!(matches!(dav.read(HEAD, 2), Err(Error::TooLarge)));
        assert!(matches!(dav.head(2), Err(Error::TooLarge)));
        server.join().unwrap();
    }

    #[test]
    fn rejects_partial_transfers_and_unexpected_content_encoding() {
        let (dav, server) = mock([
            "200 OK\r\nContent-Length: 4\r\n\r\nabc",
            "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
            "206 Partial Content\r\nContent-Range: bytes 0-2/4\r\n\r\nabc",
            "200 OK\r\nContent-Encoding: gzip\r\n\r\nabc",
            "200 OK\r\nContent-Encoding: identity\r\nContent-Length: 3\r\n\r\nabc",
        ]);
        let object = "b".repeat(64);
        for _ in 0..3 {
            assert!(matches!(dav.read(&object, 4), Err(Error::Unavailable)));
        }
        assert!(matches!(dav.read(&object, 4), Err(Error::Unsupported)));
        assert_eq!(dav.read(&object, 3).unwrap(), b"abc");
        for request in server.join().unwrap() {
            assert!(request.contains("accept-encoding: identity\r\n"));
        }
    }
}
