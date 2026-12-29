//! WebDAV cleanup uses a read-only inventory and conditional deletion.
//! No URL or opaque path supplied by the server becomes a request target.
use super::*;
use lunalockbox::store::MaintenanceStore;

mod listing;

const PROPERTIES: &str = r#"<propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getetag/></prop></propfind>"#;

impl WebDav {
    fn delete_if(&self, name: &str, tag: HeaderValue) -> Result<StatusCode> {
        let reply = self
            .request(Method::DELETE, name)?
            .header(IF_MATCH, tag)
            .send()
            .map_err(|_| Error::Unavailable)?;
        let status = reply.status();
        // Unlike 204, a 200 response may carry a body. Detect a partial reply.
        if status == StatusCode::OK {
            body(reply, 64 * 1024)?;
        }
        Ok(status)
    }

    fn check_delete(&self) -> Result<()> {
        self.prepare_update()?;
        if self.delete_verified.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.check_conditions()?;
        let actual = Self::verify_object(self.get(PROBE)?, PROBE_BYTES, None)?;
        let wrong = HeaderValue::from_static(if actual == "\"0\"" { "\"1\"" } else { "\"0\"" });
        if self.delete_if(PROBE, wrong)? != StatusCode::PRECONDITION_FAILED {
            return Err(Error::ReadOnly);
        }
        Self::verify_object(self.get(PROBE)?, PROBE_BYTES, Some(actual))?;
        self.delete_verified.store(true, Ordering::Relaxed);
        Ok(())
    }
}

impl MaintenanceStore for WebDav {
    type Identity = Box<str>;

    fn visit_objects(
        &self,
        visit: &mut dyn FnMut([u8; 32], u64, Self::Identity) -> Result<()>,
    ) -> Result<()> {
        let method = Method::from_bytes(b"PROPFIND").map_err(|_| Error::Unsupported)?;
        let response = self
            .request(method, "")?
            .header("Depth", "1")
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(PROPERTIES)
            .send()
            .map_err(|_| Error::Unavailable)?;
        if response.status() != StatusCode::MULTI_STATUS {
            return Err(Error::Unavailable);
        }
        check_response(&response, listing::MAX_BYTES)?;
        listing::read(response, &self.base, visit)
    }

    fn identity_heap_bytes(&self, tag: &Self::Identity) -> usize {
        tag.len()
    }

    fn prepare_cleanup(&self) -> Result<()> {
        self.check_delete()
    }

    fn delete_object(&self, id: &[u8; 32], identity: &Self::Identity) -> Result<()> {
        let tag = strong_etag(identity.as_bytes()).ok_or(Error::InvalidInput)?;
        self.check_delete()?;
        match self.delete_if(&hex::encode(id), tag)? {
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(()),
            StatusCode::PRECONDITION_FAILED | StatusCode::NOT_FOUND => Err(Error::Conflict),
            _ => Err(Error::Unavailable),
        }
    }
}
