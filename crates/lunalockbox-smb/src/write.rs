//! Direct writers share one exclusive staging name. Only the handle that
//! created it can publish. Never take over a stranded stage by age or retry.
use super::{Smb, TIMEOUT, confirmed, path_in, read_exact, smb_error, unavailable};
use lunalockbox::{
    Error, Result,
    store::{HEAD, HEAD_LIMIT, Revision},
};
use sha2::{Digest, Sha256};
use smb::{DirectoryOpenOptions, File, FileOpenOptions, SharePath, protocol::Status};

const STAGE: &str = ".llb-publish";

pub(super) fn revision(bytes: &[u8]) -> Revision {
    Revision(Sha256::digest(bytes).to_vec())
}

pub(super) fn status(error: &smb::Error) -> Option<u32> {
    match error {
        smb::Error::ReceivedErrorMessage(s, _) | smb::Error::UnexpectedMessageStatus(s) => Some(*s),
        _ => None,
    }
}

fn creation_error(e: smb::Error) -> Error {
    match status(&e) {
        Some(Status::U32_OBJECT_NAME_COLLISION | Status::U32_DELETE_PENDING) => Error::Conflict,
        _ => unavailable("create", Some(&e)),
    }
}

async fn discard(file: &File) -> Result<()> {
    file.delete().await.map_err(smb_error("discard"))?;
    confirmed(file.close().await)
}

async fn write_checked(file: &File, bytes: &[u8]) -> Result<()> {
    file.write_all_at(0, bytes.to_vec().into())
        .await
        .map_err(smb_error("write"))?;
    file.flush().await.map_err(smb_error("flush"))?;
    if read_exact(file, bytes.len() as u32).await? != bytes {
        return Err(Error::Corrupt);
    }
    Ok(())
}

impl Smb {
    pub(super) async fn prepare_folder(&self) -> Result<()> {
        let name = if self.folder.is_empty() {
            "."
        } else {
            &self.folder
        };
        let path = SharePath::new(name).map_err(|_| Error::InvalidInput)?;
        let open = DirectoryOpenOptions::open_existing().with_background_cleanup();
        let dir = match self.share.open_directory(&path, open).await {
            Ok(dir) => dir,
            Err(e) if name != "." && status(&e) == Some(Status::U32_OBJECT_NAME_NOT_FOUND) => {
                let create = DirectoryOpenOptions::create_new().with_background_cleanup();
                self.share
                    .open_directory(&path, create)
                    .await
                    .map_err(creation_error)?
            }
            Err(e) => return Err(unavailable("directory", Some(&e))),
        };
        if dir.opened_metadata().is_reparse_point() {
            return Err(Error::Unsupported);
        }
        // Stop at the first entry, even on an arbitrarily large share.
        let mut entries = dir.entries("*");
        let first = std::future::poll_fn(|cx| entries.as_mut().poll_next(cx)).await;
        drop(entries);
        confirmed(dir.close().await)?;
        match first {
            None => Ok(()),
            Some(Ok(_)) => Err(Error::Conflict),
            Some(Err(e)) => Err(unavailable("directory", Some(&e))),
        }
    }

    // Never reopen or overwrite an existing object. Keep the original
    // non-durable handle until the bytes and the exact EOF have been checked.
    pub(super) async fn stage(&self, path: &SharePath, bytes: &[u8]) -> Result<File> {
        if bytes.is_empty() {
            return Err(Error::InvalidInput);
        }
        if bytes.len() > HEAD_LIMIT {
            return Err(Error::TooLarge);
        }
        let options = FileOpenOptions::create_new().with_background_cleanup();
        let file = self
            .share
            .open_file(path, options)
            .await
            .map_err(creation_error)?;
        let info = file.opened_metadata();
        if info.is_reparse_point() || !info.is_empty() {
            return Err(Error::Unsupported);
        }
        if let Err(error) = write_checked(&file, bytes).await {
            discard(&file).await?;
            return Err(error);
        }
        Ok(file)
    }

    pub(super) fn install_head(
        &self,
        expected: Option<&Revision>,
        bytes: &[u8],
    ) -> Result<Revision> {
        if bytes.len() > HEAD_LIMIT {
            return Err(Error::TooLarge);
        }
        let stage = path_in(&self.folder, STAGE)?;
        let head = path_in(&self.folder, HEAD)?;
        let next = revision(bytes);
        if let Some(old) = expected {
            if old.0.len() != 32 {
                return Err(Error::ReadOnly);
            }
            if old == &next {
                return Err(Error::Conflict);
            }
        }
        let mut rename_pending = false;
        let result = self.driver.run(TIMEOUT, async {
            let file = self.stage(&stage, bytes).await?;
            // The server must serialize exclusive create with the rename
            // below. Recheck the revision while we own the staging name.
            if let Some(old) = expected {
                match self.fetch(&head, HEAD_LIMIT).await {
                    Ok(data) if revision(&data) == *old => (),
                    other => {
                        discard(&file).await?;
                        return Err(other.err().unwrap_or(Error::Conflict));
                    }
                }
            }

            // Rename consumes the staging name. The next writer may own it
            // before we receive the reply. Never touch that path again.
            // Even an outer timeout now means the commit could be live.
            rename_pending = true;
            let renamed = if expected.is_some() {
                file.rename_replace(&head).await
            } else {
                file.rename(&head).await
            };
            if let Err(e) = renamed {
                // Only a definite rejection allows disposal by the original
                // handle. Samba can deny replacement while a reader is open.
                let error = match status(&e) {
                    Some(Status::U32_OBJECT_NAME_COLLISION) => Error::Conflict,
                    Some(Status::U32_ACCESS_DENIED | Status::U32_SHARING_VIOLATION) => {
                        Error::Unavailable
                    }
                    _ => return Err(unavailable("rename", Some(&e))),
                };
                rename_pending = false;
                discard(&file).await?;
                return Err(error);
            }
            file.flush().await.map_err(smb_error("flush"))?;
            confirmed(file.close().await)?;
            Ok(next)
        });
        match result {
            Err(_) if rename_pending => Err(Error::CommitUncertain),
            other => other,
        }
    }
}
