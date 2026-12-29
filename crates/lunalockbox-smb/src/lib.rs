//! Synchronous SMB storage for LunaLockbox v1. Read-only by default.
//!
//! Use a trusted NAS configured to require SMB 3 encryption. The client
//! requires signing and denies guest sessions. Use a dedicated OS thread
//! outside Tokio. Calls from an entered runtime or its blocking pool fail.
//!
//! Before pruning, stop all other clients. Use a dedicated single-volume
//! directory whose server reports stable file IDs and matching timestamps
//! on listing and open. Delete uses the checked handle. SMB sharing permits
//! other opens, so object contents must stay immutable throughout maintenance.
//!
//! ```no_run
//! use lunalockbox::{Checkpoint, Result, Vault};
//! use lunalockbox_smb::{Location, Smb};
//!
//! fn open(url: &str, account: &str, storage_password: &str,
//!         vault_password: &[u8], trusted: Checkpoint) -> Result<Vault<Smb>> {
//!     let location = Location::parse(url)?;
//!     let store = Smb::connect(&location, account, storage_password)?;
//!     Vault::open(store, vault_password, Some(trusted))
//! }
//! ```
#![forbid(unsafe_code)]

mod location;
mod maintenance;
mod write;
pub use location::Location;

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use lunalockbox::{
    Error, Result,
    store::{HEAD, HEAD_LIMIT, Revision, Store, check_name},
};
use smb::{
    Client, CredentialProvider, Credentials, FileOpenOptions, GuestPolicy, Share, SharePath,
    ShareTarget, SigningPolicy,
};
use tokio::runtime::{Builder, Handle, Runtime};

const _: () = assert!(lunalockbox::FORMAT_VERSION == 1);
const TIMEOUT: Duration = Duration::from_secs(30);

fn smb_error(operation: &'static str) -> impl FnOnce(smb::Error) -> Error {
    move |error| unavailable(operation, Some(&error))
}

// Only fixed labels may reach diagnostics. SMB errors and their sources
// can contain credentials, paths, server replies and arbitrary text.
fn unavailable(_operation: &'static str, _error: Option<&smb::Error>) -> Error {
    #[cfg(feature = "diagnostics")]
    {
        use smb::{Error as E, error::NetworkFailure};
        use std::io::Write;
        let cause = match _error.and_then(E::network_failure) {
            Some(NetworkFailure::ConnectionLost) => "disconnected",
            Some(NetworkFailure::TimedOut) => "timeout",
            Some(NetworkFailure::SessionInvalidated) => "session",
            None => match _error {
                Some(E::ReceivedErrorMessage(..) | E::UnexpectedMessageStatus(_)) => "status",
                Some(E::SspiError(_) | E::Setup(_)) => "authentication",
                Some(E::SignatureVerificationFailed | E::TranformFailed(_)) => "protection",
                Some(E::TransportError(_) | E::IoError(_)) => "io",
                Some(E::Backpressure(_)) => "busy",
                Some(E::InvalidMessage(_) | E::MessageProcessingError(_)) => "protocol",
                Some(E::InvalidState(_)) => "state",
                Some(E::NegotiationError(_)) => "negotiation",
                Some(E::CryptoError(_)) => "crypto",
                Some(E::BinRWError(_) | E::ParsingError(_) | E::SmbMessageError(_)) => "decode",
                Some(E::ConnectionClosed) => "closed",
                Some(E::UnexpectedMessageId(..)) => "sequence",
                Some(E::UnsupportedOperation(_)) => "unsupported",
                Some(E::NotFound(_)) => "missing",
                Some(E::ChannelNotFound(..)) => "channel",
                Some(E::JoinError(_)) => "join",
                Some(E::Cancelled(_)) => "cancelled",
                Some(_) => "other",
                None if _operation == "deadline" => "timeout",
                None => "unconfirmed",
            },
        };
        let _ = writeln!(std::io::stderr().lock(), "SMB {_operation} {cause}");
    }
    Error::Unavailable
}

/// One authenticated share, reused for every object in the vault.
pub struct Smb {
    client: Client,
    share: Share,
    folder: String,
    writable: bool,
    driver: Driver,
}

// smb-rs retains static credentials for reauthentication. Supply them once,
// after connection setup, then require the caller to open a fresh session.
struct Login(Mutex<Option<Credentials>>);

impl CredentialProvider for Login {
    fn cache_key(&self) -> &str {
        // Each Smb::connect creates a separate Client with exactly one login.
        "single-session"
    }

    fn credentials(&self) -> Pin<Box<dyn Future<Output = smb::Result<Credentials>> + Send + '_>> {
        Box::pin(async {
            self.0
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .ok_or(smb::Error::SessionInvalidated)
        })
    }
}

// One I/O thread drives the authenticated connection for all readers, even
// as short-lived workers finish and the next batch starts.
struct Driver(Option<Runtime>);

impl Driver {
    fn new() -> Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        Ok(Self(Some(runtime)))
    }

    fn run<T>(&self, timeout: Duration, operation: impl Future<Output = Result<T>>) -> Result<T> {
        if Handle::try_current().is_ok() {
            return Err(Error::Unsupported);
        }
        self.0.as_ref().ok_or(Error::Closed)?.block_on(async {
            tokio::time::timeout(timeout, operation)
                .await
                .map_err(|_| unavailable("deadline", None))?
        })
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            // A blocking system resolver may outlive the connect deadline.
            runtime.shutdown_background();
        }
    }
}

impl Smb {
    /// Connect read-only. If the URL names a user it must match.
    /// Supply only the storage password here. Open the vault separately.
    pub fn connect(location: &Location, username: &str, password: &str) -> Result<Self> {
        Self::open(location, username, password, false)
    }

    /// Opt in to edits on a qualified share. All writers must use this
    /// adapter and the same server namespace. See `SECURITY.md#smb`.
    pub fn connect_writable(location: &Location, username: &str, password: &str) -> Result<Self> {
        Self::open(location, username, password, true)
    }

    fn open(location: &Location, username: &str, password: &str, writable: bool) -> Result<Self> {
        location::validate_username(username)?;
        if location.username().is_some_and(|name| name != username)
            || password.is_empty()
            || password.len() > 4096
            || password.contains('\0')
        {
            return Err(Error::InvalidInput);
        }
        // The client also uses the endpoint as the server name in the UNC path.
        let endpoint = if location.port == 445 {
            location.host.clone()
        } else {
            format!("{}:{}", location.host, location.port)
        };
        let target =
            ShareTarget::new(endpoint, &location.share).map_err(|_| Error::InvalidInput)?;
        let driver = Driver::new()?;
        let client = Client::with_policies(SigningPolicy::Required, GuestPolicy::Deny);
        // Runtime::block_on polls its outer future on the caller. Schedule
        // setup on the single I/O worker alongside the SMB protocol tasks.
        // Cross-thread setup intermittently failed before the first read.
        let login = Login(Mutex::new(Some(Credentials::ntlm(username, password))));
        let (client, share) = driver.run(TIMEOUT, async move {
            tokio::spawn(async move {
                let session = client
                    .authenticate(target.server(), Credentials::Provider(Arc::new(login)))
                    .await
                    .map_err(smb_error("connect"))?;
                let share = session
                    .connect_share(target.share())
                    .await
                    .map_err(smb_error("share"))?;
                Ok((client, share))
            })
            .await
            .map_err(|_| Error::Unavailable)?
        })?;
        Ok(Self {
            client,
            share,
            folder: location.folder.clone(),
            writable,
            driver,
        })
    }

    async fn fetch(&self, path: &SharePath, limit: usize) -> Result<Vec<u8>> {
        let options = FileOpenOptions::open_existing().with_background_cleanup();
        let file = self
            .share
            .open_file(path, options)
            .await
            .map_err(smb_error("open"))?;
        let result = read_object(&file, limit).await;
        let closed = file.close().await;
        let bytes = result?;
        confirmed(closed)?;
        Ok(bytes)
    }
}

impl Drop for Smb {
    fn drop(&mut self) {
        let _ = self.driver.run(Duration::from_secs(2), async {
            self.client.close().await.map_err(smb_error("disconnect"))
        });
    }
}

fn object_path(folder: &str, name: &str) -> Result<SharePath> {
    check_name(name)?;
    path_in(folder, name)
}

fn path_in(folder: &str, name: &str) -> Result<SharePath> {
    let path = if folder.is_empty() {
        name.to_owned()
    } else {
        format!("{folder}\\{name}")
    };
    SharePath::new(path).map_err(|_| Error::InvalidInput)
}

fn confirmed(closed: smb::Result<smb::CloseOutcome>) -> Result<()> {
    match closed {
        Ok(smb::CloseOutcome::Confirmed) => Ok(()),
        _ => Err(unavailable("close", closed.as_ref().err())),
    }
}

fn bounded_len(len: u64, limit: usize) -> Result<u32> {
    // The head is the largest possible record. Even a caller passing
    // usize::MAX cannot let the server choose an unbounded allocation.
    if len > limit.min(HEAD_LIMIT) as u64 {
        return Err(Error::TooLarge);
    }
    u32::try_from(len).map_err(|_| Error::TooLarge)
}

async fn read_object(file: &smb::File, limit: usize) -> Result<Vec<u8>> {
    let metadata = file.opened_metadata();
    if metadata.is_reparse_point() {
        return Err(Error::Unsupported);
    }
    let len = bounded_len(metadata.len(), limit)?;
    read_exact(file, len).await
}

async fn read_exact(file: &smb::File, len: u32) -> Result<Vec<u8>> {
    // Read exactly the bounded length in negotiated SMB requests. Probe
    // the same handle for growth or a misleading length before returning.
    let bytes = file
        .read_exact_at(0, len)
        .await
        .map_err(smb_error("read"))?;
    let extra = file
        .read_at(len.into(), 1)
        .await
        .map_err(smb_error("eof"))?;
    if !extra.is_empty() {
        return Err(Error::TooLarge);
    }
    Ok(bytes.into())
}

impl Store for Smb {
    fn parallel_reader(&self) -> Option<&(dyn Store + Sync)> {
        // Never use worker threads to bypass the entered-runtime check in run.
        Handle::try_current().is_err().then_some(self)
    }

    fn prepare_create(&self) -> Result<()> {
        self.prepare_update()?;
        self.driver.run(TIMEOUT, self.prepare_folder())
    }

    fn prepare_update(&self) -> Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(Error::ReadOnly)
        }
    }

    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let path = object_path(&self.folder, name)?;
        self.driver.run(TIMEOUT, self.fetch(&path, limit))
    }

    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        let bytes = self.read(HEAD, limit)?;
        let token = if self.writable {
            write::revision(&bytes)
        } else {
            Revision::read_only()
        };
        Ok((bytes, token))
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.prepare_update()?;
        if name == HEAD {
            return Err(Error::InvalidInput);
        }
        let path = object_path(&self.folder, name)?;
        self.driver.run(TIMEOUT, async {
            let file = self.stage(&path, bytes).await?;
            confirmed(file.close().await)
        })
    }

    fn publish(&self, expected: Option<&Revision>, bytes: &[u8]) -> Result<Revision> {
        self.prepare_update()?;
        self.install_head(expected, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn credentials_are_consumed_once() {
        let login = Login(Mutex::new(Some(Credentials::ntlm("user", "disposable"))));
        assert!(matches!(
            login.credentials().await,
            Ok(Credentials::Ntlm { .. })
        ));
        assert!(matches!(
            login.credentials().await,
            Err(smb::Error::SessionInvalidated)
        ));
    }

    #[test]
    fn only_flat_vault_objects_can_be_requested() {
        assert_eq!(object_path("", HEAD).unwrap().as_str(), HEAD);
        let name = "a1".repeat(32);
        assert_eq!(
            object_path("box", &name).unwrap().as_str(),
            format!("box\\{name}")
        );
        for other in [
            "",
            ".",
            "../head.llb",
            "head.llb:stream",
            "x\\head.llb",
            &"F".repeat(64),
        ] {
            assert!(matches!(
                object_path("box", other),
                Err(Error::InvalidInput)
            ));
        }
    }

    #[test]
    fn advertised_size_must_fit_both_limits() {
        assert_eq!(bounded_len(0, 0).unwrap(), 0);
        assert_eq!(bounded_len(99, 99).unwrap(), 99);
        assert!(matches!(bounded_len(100, 99), Err(Error::TooLarge)));
        assert_eq!(
            bounded_len(HEAD_LIMIT as u64, usize::MAX).unwrap() as usize,
            HEAD_LIMIT
        );
        for size in [HEAD_LIMIT as u64 + 1, u64::MAX] {
            assert!(matches!(
                bounded_len(size, usize::MAX),
                Err(Error::TooLarge)
            ));
        }
    }

    #[test]
    fn invalid_credentials_fail_before_connect() {
        let location = Location::parse("smb://alice@nas.example/share/").unwrap();
        for (name, password) in [
            ("bob", "secret"),
            ("alice", ""),
            ("", "secret"),
            ("alice", "a\0b"),
        ] {
            assert!(matches!(
                Smb::connect(&location, name, password),
                Err(Error::InvalidInput)
            ));
        }
    }

    #[test]
    fn stalled_operation_has_an_independent_deadline() {
        let driver = Driver::new().unwrap();
        std::thread::scope(|scope| {
            let stalled =
                scope.spawn(|| driver.run::<()>(Duration::from_millis(10), std::future::pending()));
            assert!(driver.run(TIMEOUT, async { Ok(()) }).is_ok());
            assert!(matches!(stalled.join().unwrap(), Err(Error::Unavailable)));
        });
    }

    #[tokio::test(flavor = "current_thread")]
    async fn entered_runtime_rejects_blocking_calls() {
        let driver = Driver::new().unwrap();
        let result = driver.run(TIMEOUT, async { Ok(()) });
        assert!(matches!(result, Err(Error::Unsupported)));
    }
}
