//! Conditional deletion for a dedicated, single-volume share with immutable
//! object files. Stop all other clients before maintenance. The SMB client
//! permits shared opens, so outside edits in place cannot be serialized here.
use std::{future::poll_fn, time::SystemTime};

use lunalockbox::{
    Error, Result,
    store::{MaintenanceStore, Store, check_name},
};
use smb::{DirectoryOpenOptions, FileOpenOptions, SharePath, protocol::Status};

use super::{Smb, TIMEOUT, confirmed, object_path, smb_error, unavailable, write::status};

/// Stable on-disk identity and change indicators from the listing. Access
/// time is excluded because reading a file can change it.
#[derive(PartialEq, Eq)]
pub struct Identity {
    volume: u64,
    file: u64,
    bytes: u64,
    created: SystemTime,
    written: SystemTime,
    changed: SystemTime,
}

impl Identity {
    fn matches(&self, file: &smb::ResourceMetadata) -> bool {
        !file.is_reparse_point()
            && file.volume_id() == Some(self.volume)
            && file.file_id() == Some(self.file)
            && file.len() == self.bytes
            && file.created() == self.created
            && file.written() == self.written
            && file.changed() == self.changed
    }
}

impl MaintenanceStore for Smb {
    type Identity = Identity;

    fn visit_objects(
        &self,
        visit: &mut dyn FnMut([u8; 32], u64, Identity) -> Result<()>,
    ) -> Result<()> {
        let folder = if self.folder.is_empty() {
            "."
        } else {
            &self.folder
        };
        let path = SharePath::new(folder).map_err(|_| Error::InvalidInput)?;
        let options = DirectoryOpenOptions::open_existing().with_background_cleanup();
        let dir = self.driver.run(TIMEOUT, async {
            self.share
                .open_directory(&path, options)
                .await
                .map_err(smb_error("directory"))
        })?;
        let info = dir.opened_metadata();
        if info.is_reparse_point() {
            return Err(Error::Unsupported);
        }
        let volume = info.volume_id().ok_or(Error::Unsupported)?;
        let mut entries = dir.entries("*");
        // Stream bounded batches. A deadline for the entire directory would
        // make a large vault unmaintainable even when the server is healthy.
        let mut remaining = 64 * 1024 * 1024usize;
        loop {
            let finished = self.driver.run(TIMEOUT, async {
                for _ in 0..256 {
                    let Some(entry) = poll_fn(|cx| entries.as_mut().poll_next(cx)).await else {
                        return Ok(true);
                    };
                    remaining = remaining.checked_sub(1).ok_or(Error::TooLarge)?;
                    let entry = entry.map_err(smb_error("directory"))?;
                    let name = entry.name();
                    if name.len() != 64 || check_name(name).is_err() {
                        continue;
                    }
                    if entry.is_directory() || entry.is_reparse_point() {
                        return Err(Error::Unsupported);
                    }
                    let mut id = [0; 32];
                    hex::decode_to_slice(name, &mut id).map_err(|_| Error::Corrupt)?;
                    let identity = Identity {
                        volume,
                        file: entry.file_id().ok_or(Error::Unsupported)?,
                        bytes: entry.len(),
                        created: entry.created(),
                        written: entry.written(),
                        changed: entry.changed(),
                    };
                    visit(id, entry.len(), identity)?;
                }
                Ok(false)
            })?;
            if finished {
                break;
            }
        }
        drop(entries);
        self.driver
            .run(TIMEOUT, async { confirmed(dir.close().await) })
    }

    fn delete_object(&self, id: &[u8; 32], identity: &Identity) -> Result<()> {
        self.prepare_update()?;
        let path = object_path(&self.folder, &hex::encode(id))?;
        self.driver.run(TIMEOUT, async {
            // Only the handle checked against the preview may mark this file
            // for deletion. Never retry or issue a separate path-based delete.
            let options = FileOpenOptions::open_existing()
                .delete(true)
                .with_background_cleanup();
            let file = self
                .share
                .open_file(&path, options)
                .await
                .map_err(smb_error("open"))?;
            if !identity.matches(&file.opened_metadata()) {
                confirmed(file.close().await)?;
                return Err(Error::Conflict);
            }
            file.delete().await.map_err(smb_error("delete"))?;
            confirmed(file.close().await)?;
            // Close can succeed while removal is still pending another open.
            let check = FileOpenOptions::open_existing().with_background_cleanup();
            match self.share.open_file(&path, check).await {
                Err(e) if status(&e) == Some(Status::U32_OBJECT_NAME_NOT_FOUND) => Ok(()),
                Err(e) => Err(unavailable("delete", Some(&e))),
                Ok(_) => Err(Error::Conflict),
            }
        })
    }
}
