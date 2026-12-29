//! Shared terminal commands for applications supplying their own vault store.
#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Subcommand, ValueEnum};
use lunalockbox::{
    Checkpoint, CipherId, Edit, Entry, Error, FORMAT_VERSION, Import, MAX_PATH_BYTES, Query,
    Result, Vault, parse_tag_list,
    store::{MaintenanceStore, Store},
    validate_path,
};
#[cfg(unix)]
use lunalockbox::{ImportReport, TreeOptions};
use zeroize::Zeroizing;

#[cfg(unix)]
mod manifest;
#[cfg(unix)]
mod terminal;
#[cfg(unix)]
pub use terminal::prompt;

/// Parse arguments or exit with help, version or a redacted usage error.
/// Unexpected arguments may contain text intended for a private prompt.
pub fn parse_cli<T: clap::Parser>() -> T {
    let command = T::command();
    let args: Vec<_> = std::env::args_os().collect();
    // Clap merges global options across the subcommand boundary. Never let
    // a second checkpoint or trust file silently replace the first.
    for option in command
        .get_arguments()
        .filter(|arg| arg.is_global_set() && matches!(arg.get_action(), clap::ArgAction::Set))
    {
        let Some(name) = option.get_long() else {
            continue;
        };
        let flag = format!("--{name}");
        let count = args
            .iter()
            .skip(1)
            .take_while(|s| *s != "--")
            .filter(|s| {
                let key = s.as_encoded_bytes().split(|&b| b == b'=').next();
                key == Some(flag.as_bytes())
            })
            .count();
        if count > 1 {
            clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                format!("Specify {flag} only once. Run --help for usage.\n"),
            )
            .exit();
        }
    }
    command
        .try_get_matches_from(args)
        .and_then(|mut matches| T::from_arg_matches_mut(&mut matches))
        .unwrap_or_else(|error| {
            let Some(reason) = error.kind().as_str() else {
                error.exit();
            };
            clap::Error::raw(error.kind(), format!("{reason}. Run --help for usage.\n")).exit()
        })
}

/// Flatten these options into a client-specific command-line parser.
#[derive(Args)]
pub struct Options {
    /// Require descent from the trusted checkpoint in this local file.
    #[arg(long, global = true, value_name = "FILE")]
    expect: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Cipher {
    /// XChaCha20-Poly1305
    Chacha,
    /// AES-256-GCM-SIV
    Aes,
    /// AES-256-GCM-SIV followed by XChaCha20-Poly1305
    Cascade,
}

#[derive(Clone, Copy, ValueEnum)]
enum TagMode {
    Add,
    Remove,
    Replace,
}

impl From<TagMode> for lunalockbox::TagMode {
    fn from(mode: TagMode) -> Self {
        match mode {
            TagMode::Add => Self::Add,
            TagMode::Remove => Self::Remove,
            TagMode::Replace => Self::Replace,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a new vault.
    Create {
        vault: String,
        /// Select the cipher suite for this vault. Later commands detect it automatically.
        #[arg(long, value_enum, default_value_t = Cipher::Chacha)]
        cipher: Cipher,
    },
    /// Copy one local source file into the vault, prompting for its path and tags.
    Add { vault: String, source: PathBuf },
    /// Import a directory tree with shared tags or a per-file manifest.
    #[cfg(unix)]
    ImportTree {
        vault: String,
        source: PathBuf,
        /// Local file of exact relative paths and tags (JSONL, JSON, CSV, TSV or TXT).
        #[arg(long, value_name = "FILE")]
        manifest: Option<PathBuf>,
        /// Import only paths named in the manifest.
        #[arg(long, requires = "manifest", conflicts_with = "strict")]
        listed_only: bool,
        /// Require an exact match between the manifest and selected files.
        #[arg(long, requires = "manifest")]
        strict: bool,
        /// Skip dotfiles and entire dot-prefixed directories.
        #[arg(long)]
        exclude_hidden: bool,
        /// Validate and count changes without uploading files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Apply a local tag manifest to files already in the vault.
    #[cfg(unix)]
    ImportTags {
        vault: String,
        manifest: PathBuf,
        #[arg(long, value_enum, default_value_t=TagMode::Add)]
        mode: TagMode,
        /// Reject rows with no matching vault file.
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Write a private plaintext JSONL manifest to a new local file.
    #[cfg(unix)]
    ExportTags { vault: String, destination: PathBuf },
    /// Display files, sizes and tags in the current snapshot.
    List { vault: String },
    /// Find files using a private tag query.
    Search { vault: String },
    /// Browse assigned tags and file counts by prefix.
    Tags {
        vault: String,
        /// Count within a privately entered search.
        #[arg(long)]
        filtered: bool,
    },
    /// Replace the complete tag set for one file.
    Tag { vault: String },
    /// Add, remove or replace tags on all files matching a private query.
    TagMany {
        vault: String,
        #[arg(long, value_enum, default_value_t = TagMode::Add)]
        mode: TagMode,
    },
    /// Move a file without re-uploading its contents.
    Move { vault: String },
    /// Prepend a folder to each matching path, preserving its hierarchy.
    MoveMany {
        vault: String,
        /// Use just the original basename. Conflicting destinations abort.
        #[arg(long)]
        flatten: bool,
        /// Also prompt for tag changes in the same commit.
        #[arg(long, value_enum)]
        tags: Option<TagMode>,
    },
    /// Remove a file from the catalog. Its objects remain until pruning.
    Remove { vault: String },
    /// Remove all matching entries from the current catalog.
    RemoveMany { vault: String },
    /// Export a file to a new plaintext destination.
    #[cfg(unix)]
    Extract { vault: String, destination: PathBuf },
    /// Export a vault folder to a new plaintext directory.
    #[cfg(unix)]
    ExtractTree { vault: String, destination: PathBuf },
    /// Read and authenticate every file in the current snapshot.
    Verify { vault: String },
    /// Change the vault password after confirming the new one.
    ChangePassword { vault: String },
    /// Print a checkpoint for separate, trusted storage or save it privately.
    Checkpoint {
        vault: String,
        /// Save to a new private file outside the vault instead of printing.
        #[cfg(unix)]
        #[arg(long, value_name = "FILE")]
        save: Option<PathBuf>,
    },
    /// Preview manual cleanup. Stop other clients and verify a backup first.
    Prune {
        vault: String,
        /// Permanently delete objects after confirmation. Requires --expect for the current snapshot.
        #[arg(long)]
        apply: bool,
    },
}

impl Options {
    /// Raw location argument. Its interpretation belongs to the calling client.
    pub fn location(&self) -> &str {
        match &self.command {
            Command::Create { vault, .. }
            | Command::Add { vault, .. }
            | Command::List { vault }
            | Command::Search { vault }
            | Command::Tags { vault, .. }
            | Command::Tag { vault }
            | Command::TagMany { vault, .. }
            | Command::Move { vault }
            | Command::MoveMany { vault, .. }
            | Command::Remove { vault }
            | Command::RemoveMany { vault }
            | Command::Verify { vault }
            | Command::ChangePassword { vault }
            | Command::Checkpoint { vault, .. }
            | Command::Prune { vault, .. } => vault,
            #[cfg(unix)]
            Command::ImportTree { vault, .. }
            | Command::ImportTags { vault, .. }
            | Command::ExportTags { vault, .. }
            | Command::Extract { vault, .. }
            | Command::ExtractTree { vault, .. } => vault,
        }
    }
}

/// Read a private field directly from the controlling terminal.
#[cfg(not(unix))]
pub fn prompt(label: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(label)?))
}

fn display<'a>(
    out: &mut impl Write,
    vault: &Vault<impl Store>,
    files: impl IntoIterator<Item = &'a Entry>,
) -> Result<()> {
    for entry in files {
        // Rust's string Debug escape rules cover terminal controls and bidi marks.
        write!(out, "{:?}\t{}", entry.path(), entry.size())?;
        for tag in vault.tags(entry.path())? {
            write!(out, "\t{tag:?}")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

// A closed output pipe cannot undo a published update.
fn report_commit(out: &mut impl Write, message: impl std::fmt::Display) {
    let _ = writeln!(out, "{message}").and_then(|()| out.flush());
}

const TAGS: &str = "Tags (space-separated, tag=\"two words\", blank for none): ";
const REPLACEMENT: &str = "Replacement tags (space-separated, tag=\"two words\", blank to clear): ";
#[cfg(unix)]
const FOLDER: &str = "Vault folder (blank for root): ";

fn read_tags(label: &str) -> Result<Zeroizing<Vec<String>>> {
    parse_tag_list(&prompt(label)?)
}

fn tag_refs(tags: &[String]) -> Vec<&str> {
    tags.iter().map(String::as_str).collect()
}

fn add_file(vault: &mut Vault<impl Store>, source: &Path) -> Result<()> {
    let (file, size) = regular_input(source)?;
    let path = prompt("Vault path (blank for source filename): ")?;
    let name = if path.is_empty() {
        source
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::InvalidInput)?
    } else {
        &path
    };
    let tags = read_tags(TAGS)?;
    vault.add_many([Import {
        path: name,
        tags: &tag_refs(&tags),
        size,
        modified: file.metadata()?.modified().ok(),
        open: || Ok(file),
    }])
}

fn select_paths(vault: &Vault<impl Store>, out: &mut impl Write) -> Result<Zeroizing<Vec<String>>> {
    let query = Query::parse(&prompt("Search: ")?)?;
    // Own just the paths from this bounded catalog so the edit can borrow the vault mutably.
    let paths = Zeroizing::new(
        vault
            .search(&query)?
            .map(|file| file.path().to_owned())
            .collect::<Vec<_>>(),
    );
    writeln!(out, "Matched {} file(s).", paths.len())?;
    out.flush()?;
    Ok(paths)
}

fn confirm(action: &str, count: usize) -> Result<()> {
    // Put the warning on the controlling terminal even if stdout is redirected.
    let warning = match action {
        "prune" => concat!(
            "Pruning permanently deletes unreferenced objects. ",
            "Confirm you have a backup and all other clients and sync tools are stopped. "
        ),
        "remove" => "Lockbox cannot undo removal. Recovery requires a separate backup. ",
        _ => "",
    };
    let expected = format!("{action} {count}");
    if prompt(&format!("{warning}Type '{expected}' to confirm: "))?.as_str() != expected {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn tag_many(vault: &mut Vault<impl Store>, paths: &[String], mode: TagMode) -> Result<()> {
    let input = read_tags(match mode {
        TagMode::Add => "Tags to add (space-separated, tag=\"two words\"): ",
        TagMode::Remove => "Tags to remove (space-separated, tag=\"two words\"): ",
        TagMode::Replace => REPLACEMENT,
    })?;
    let tags = tag_refs(&input);
    let action = match mode {
        TagMode::Replace if tags.is_empty() => "clear",
        TagMode::Replace => "replace",
        _ if tags.is_empty() => return Err(Error::InvalidInput),
        TagMode::Add => "tag",
        TagMode::Remove => "untag",
    };
    confirm(action, paths.len())?;
    vault.edit_many(paths.iter().map(|path| match mode {
        TagMode::Add => Edit::AddTags { path, tags: &tags },
        TagMode::Remove => Edit::RemoveTags { path, tags: &tags },
        TagMode::Replace => Edit::SetTags { path, tags: &tags },
    }))
}

fn destinations(paths: &[String], flatten: bool) -> Result<Zeroizing<Vec<String>>> {
    let folder = prompt("New vault folder: ")?;
    validate_path(&folder)?;
    // A shared prefix can multiply across every entry. Bound copies before allocating them.
    let mut remaining = MAX_PATH_BYTES;
    let mut names = Zeroizing::new(Vec::with_capacity(paths.len()));
    for path in paths {
        let path = if flatten {
            path.rsplit('/').next().unwrap()
        } else {
            path.as_str()
        };
        let len = folder.len() + 1 + path.len();
        remaining = remaining.checked_sub(len).ok_or(Error::TooLarge)?;
        names.push([folder.as_str(), "/", path].concat());
    }
    Ok(names)
}

// Check the opened handle. Waiting for a FIFO writer would otherwise happen
// before we can reject a non-file source, checkpoint or CA certificate.
fn regular_input(path: &Path) -> Result<(File, u64)> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::InvalidInput);
    }
    Ok((file, metadata.len()))
}

/// Load a bounded regular configuration file. Reject incomplete reads.
pub fn bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let (file, size) = regular_input(path)?;
    if size > limit as u64 {
        return Err(Error::TooLarge);
    }
    let mut data = Vec::new();
    file.take(size.saturating_add(1)).read_to_end(&mut data)?;
    if data.len() as u64 != size {
        return Err(Error::Unavailable);
    }
    Ok(data)
}

/// A command with its local inputs validated before any storage side effects.
/// The password remains in this terminal client until the vault is opened.
pub struct Prepared {
    command: Command,
    password: Zeroizing<String>,
    replacement: Option<Zeroizing<String>>,
    pin: Option<Checkpoint>,
}

fn read_password(label: &str) -> Result<Zeroizing<String>> {
    let password = prompt(label)?;
    if password.is_empty() || password.len() > 4096 {
        return Err(Error::InvalidInput);
    }
    Ok(password)
}

impl Options {
    /// Check the local checkpoint file and privately prompt for the vault password.
    pub fn prepare(self) -> Result<Prepared> {
        let create = self.creating();
        if matches!(self.command, Command::Prune { apply: true, .. }) && self.expect.is_none() {
            return Err(Error::InvalidInput);
        }
        let pin = match self.expect {
            Some(_) if create => return Err(Error::InvalidInput),
            Some(path) => {
                let bytes = Zeroizing::new(bounded_file(&path, 82)?);
                let s = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidInput)?;
                Some(Checkpoint::from_hex(s.trim_end_matches(['\r', '\n']))?)
            }
            None => None,
        };
        let password = read_password("Vault password: ")?;
        if create && password != prompt("Confirm vault password: ")? {
            return Err(Error::InvalidInput);
        }
        let replacement = if matches!(self.command, Command::ChangePassword { .. }) {
            let new = read_password("New vault password: ")?;
            if new == password || new != prompt("Confirm new vault password: ")? {
                return Err(Error::InvalidInput);
            }
            Some(new)
        } else {
            None
        };
        Ok(Prepared {
            command: self.command,
            password,
            replacement,
            pin,
        })
    }

    /// True when the host needs a new storage directory.
    pub fn creating(&self) -> bool {
        matches!(self.command, Command::Create { .. })
    }

    /// Whether the selected operation needs permission to change the vault.
    pub fn requires_write(&self) -> bool {
        match self.command {
            Command::List { .. }
            | Command::Search { .. }
            | Command::Tags { .. }
            | Command::Verify { .. }
            | Command::Prune { apply: false, .. }
            | Command::Checkpoint { .. } => false,
            #[cfg(unix)]
            Command::Extract { .. }
            | Command::ExtractTree { .. }
            | Command::ImportTree { dry_run: true, .. }
            | Command::ImportTags { dry_run: true, .. }
            | Command::ExportTags { .. } => false,
            _ => true,
        }
    }

    /// True for a local prune operation requiring exclusive access.
    pub fn maintenance(&self) -> bool {
        matches!(self.command, Command::Prune { .. })
    }

    /// Check permission before prompting or connecting. Read commands always
    /// use a read-only store, even when the user supplied `--allow-writes`.
    pub fn remote_write(&self, allow_writes: bool) -> Result<bool> {
        let write = self.requires_write();
        if write && !allow_writes {
            eprintln!(
                "Remote storage is read-only by default. Use --allow-writes only on a qualified deployment."
            );
            return Err(Error::ReadOnly);
        }
        Ok(write)
    }
}

fn cleanup(apply: bool, count: usize, bytes: u64, run: impl FnOnce() -> Result<()>) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Plan to delete {count} unreferenced object(s) ({bytes} bytes)."
    )?;
    if apply {
        out.flush()?;
        confirm("prune", count)?;
        run()?;
        report_commit(&mut out, "Pruning complete.");
    } else {
        writeln!(out, "Preview only. No objects deleted.")?;
        out.flush()?;
    }
    Ok(())
}

#[cfg(unix)]
fn with_rows(
    path: &Path,
    source: Option<&Path>,
    apply: impl FnOnce(&mut dyn Iterator<Item = Result<(String, Vec<String>)>>) -> Result<ImportReport>,
) -> Result<ImportReport> {
    let mut number = 0;
    let result = apply(&mut manifest::read(path, source, &mut number)?);
    if result.is_err() && number > 0 {
        eprintln!("Check the path, labels and syntax at manifest line {number}.");
    } else if matches!(result, Err(Error::NotFound)) {
        eprintln!("The manifest and file selection do not match.");
    }
    result
}

#[cfg(unix)]
fn report_import(out: &mut impl Write, action: &str, dry_run: bool, report: ImportReport) {
    let label = if dry_run {
        "Preview only. Would change"
    } else {
        action
    };
    report_commit(
        out,
        format_args!(
            "{label} {} file(s). Matched {}, missing {}, unlisted {}, skipped hidden entries {}, skipped unsupported entries {}, duplicate tags removed {}.",
            report.files,
            report.matched,
            report.missing,
            report.unlisted,
            report.hidden,
            report.unsupported,
            report.duplicates_removed
        ),
    );
}

impl Prepared {
    /// Let a host reject reuse of either vault password for another purpose.
    pub fn password_matches(&self, candidate: &str) -> bool {
        self.password.as_str() == candidate
            || self
                .replacement
                .as_ref()
                .is_some_and(|new| new.as_str() == candidate)
    }

    /// Run local operations, including pruning under an exclusive maintenance lock.
    #[cfg(unix)]
    pub fn execute_local(self, store: lunalockbox::store::Local) -> Result<()> {
        if let Command::ImportTree {
            vault,
            manifest: Some(path),
            ..
        }
        | Command::ImportTags {
            vault,
            manifest: path,
            ..
        } = &self.command
            && path
                .canonicalize()?
                .starts_with(std::fs::canonicalize(vault)?)
        {
            eprintln!("Keep the plaintext manifest outside the vault.");
            return Err(Error::InvalidInput);
        }
        let Command::Prune { apply, .. } = self.command else {
            return self.execute(store);
        };
        let mut vault = Vault::open(store, self.password, self.pin)?;
        if apply && self.pin != Some(vault.checkpoint()?) {
            return Err(Error::History);
        }
        let plan = vault.prune_plan()?;
        cleanup(apply, plan.objects(), plan.bytes(), || {
            plan.apply(self.pin.ok_or(Error::InvalidInput)?)
        })
    }

    /// In-place cleanup on a qualified remote provider. Only applied plans write.
    pub fn execute_remote(self, store: impl MaintenanceStore) -> Result<()> {
        let Command::Prune { apply, .. } = self.command else {
            return self.execute(store);
        };
        let mut vault = Vault::open(store, self.password, self.pin)?;
        if apply && self.pin != Some(vault.checkpoint()?) {
            return Err(Error::History);
        }
        let plan = vault.remote_prune_plan()?;
        if plan.deferred() != 0 {
            writeln!(
                io::stdout().lock(),
                "Partial plan. {} additional objects require a new checkpoint and another pass.",
                plan.deferred()
            )?;
        }
        cleanup(apply, plan.objects(), plan.bytes(), || {
            plan.apply(self.pin.ok_or(Error::InvalidInput)?)
        })
    }

    /// Run the selected operation, dropping passwords after unlock or password change.
    pub fn execute(self, store: impl Store) -> Result<()> {
        let mut vault = if let Command::Create { cipher, .. } = &self.command {
            let id = match cipher {
                Cipher::Chacha => CipherId::XChaCha20Poly1305,
                Cipher::Aes => CipherId::Aes256GcmSiv,
                Cipher::Cascade => CipherId::Cascade,
            };
            let created = Vault::create_with_cipher(store, self.password.as_bytes(), id)?;
            drop(self.password);
            created
        } else if let Some(new) = self.replacement {
            let mut current = Vault::open(store, self.password.as_bytes(), self.pin)?;
            current.change_password(self.password.as_bytes(), new.as_bytes())?;
            drop(self.password);
            current
        } else {
            Vault::open(store, self.password, self.pin)?
        };
        let mut out = io::stdout().lock();
        match &self.command {
            Command::Create { .. } => {}
            Command::Add { source, .. } => add_file(&mut vault, source)?,
            #[cfg(unix)]
            Command::ImportTree {
                source,
                manifest,
                strict,
                listed_only,
                exclude_hidden,
                dry_run,
                ..
            } => {
                let folder = prompt(FOLDER)?;
                let opts = TreeOptions {
                    strict: *strict,
                    listed_only: *listed_only,
                    exclude_hidden: *exclude_hidden,
                    dry_run: *dry_run,
                };
                let report = match manifest {
                    Some(path) => with_rows(path, Some(source), |rows| {
                        vault.import_tree_tagged_with(source, &folder, rows, opts)
                    })?,
                    None => {
                        let tags = read_tags(TAGS)?;
                        vault.import_tree_with(source, &folder, &tag_refs(&tags), opts)?
                    }
                };
                report_import(&mut out, "Imported", *dry_run, report);
                return Ok(());
            }
            #[cfg(unix)]
            Command::ImportTags {
                manifest,
                mode,
                strict,
                dry_run,
                ..
            } => {
                let folder = prompt(FOLDER)?;
                let report = with_rows(manifest, None, |rows| {
                    vault.import_tags(&folder, rows, (*mode).into(), *strict, *dry_run)
                })?;
                report_import(&mut out, "Updated", *dry_run, report);
                return Ok(());
            }
            #[cfg(unix)]
            Command::ExportTags { destination, .. } => {
                if !destination
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("jsonl"))
                {
                    eprintln!("Choose a new .jsonl file outside the vault.");
                    return Err(Error::InvalidInput);
                }
                lunalockbox::export_new(destination, |file| manifest::write(file, &vault))?;
                report_commit(&mut out, "Exported plaintext tags.");
                return Ok(());
            }
            Command::List { .. } => display(&mut out, &vault, vault.files()?)?,
            Command::Search { .. } => {
                let query = Query::parse(&prompt("Search: ")?)?;
                display(&mut out, &vault, vault.search(&query)?)?;
            }
            Command::Tags { filtered, .. } => {
                let prefix = prompt("Tag prefix (blank for all): ")?;
                let counts = if *filtered {
                    vault
                        .select(&Query::parse(&prompt("Search: ")?)?)?
                        .tag_counts(&prefix)
                } else {
                    vault.tag_counts(&prefix)?
                };
                for (tag, n) in counts {
                    writeln!(out, "{tag:?}\t{n}")?;
                }
            }
            Command::Tag { .. } => {
                let path = prompt("Vault path: ")?;
                let tags = read_tags(REPLACEMENT)?;
                vault.set_tags(&path, &tag_refs(&tags))?;
            }
            Command::TagMany { mode, .. } => {
                let paths = select_paths(&vault, &mut out)?;
                if !paths.is_empty() {
                    tag_many(&mut vault, &paths, *mode)?;
                }
            }
            Command::Move { .. } => {
                vault.rename(&prompt("Vault path: ")?, &prompt("New vault path: ")?)?
            }
            Command::MoveMany { flatten, tags, .. } => {
                let paths = select_paths(&vault, &mut out)?;
                if !paths.is_empty() {
                    let names = destinations(&paths, *flatten)?;
                    let input = tags
                        .map(|mode| {
                            read_tags(if matches!(mode, TagMode::Replace) {
                                REPLACEMENT
                            } else {
                                TAGS
                            })
                        })
                        .transpose()?;
                    let labels = input.as_ref().map(|i| tag_refs(i)).unwrap_or_default();
                    confirm("move", paths.len())?;
                    vault.edit_many(paths.iter().zip(names.iter()).map(
                        |(path, destination)| match tags {
                            Some(mode) => Edit::MoveAndTag {
                                path,
                                destination,
                                mode: (*mode).into(),
                                tags: &labels,
                            },
                            None => Edit::Rename { path, destination },
                        },
                    ))?;
                }
            }
            Command::Remove { .. } => {
                let path = prompt("Vault path to remove: ")?;
                confirm("remove", 1)?;
                vault.remove(&path)?;
            }
            Command::RemoveMany { .. } => {
                let paths = select_paths(&vault, &mut out)?;
                if !paths.is_empty() {
                    confirm("remove", paths.len())?;
                    vault.edit_many(paths.iter().map(|path| Edit::Remove { path }))?;
                }
            }
            #[cfg(unix)]
            Command::Extract { destination, .. } => {
                vault.extract(&prompt("Vault path: ")?, destination)?
            }
            #[cfg(unix)]
            Command::ExtractTree { destination, .. } => {
                let n = vault.extract_tree(&prompt(FOLDER)?, destination).inspect_err(|error| {
                    if matches!(error, Error::Unsupported | Error::Conflict) {
                        eprintln!("Check for an existing destination, incompatible names, name collisions or unsupported filesystem operations.");
                    }
                })?;
                report_commit(&mut out, format_args!("Extracted {n} file(s)."));
                return Ok(());
            }
            Command::Verify { .. } => {
                vault.verify()?;
                writeln!(
                    out,
                    "Verified {} file(s) using {} (format v{}).",
                    vault.files()?.len(),
                    vault.cipher()?,
                    FORMAT_VERSION
                )?;
            }
            Command::ChangePassword { .. } => {
                report_commit(&mut out, "Vault password changed.");
                return Ok(());
            }
            #[cfg(unix)]
            Command::Checkpoint {
                save: Some(path), ..
            } => {
                vault.checkpoint()?.save_new(path)?;
                report_commit(&mut out, "Checkpoint saved.");
                return Ok(());
            }
            Command::Checkpoint { .. } => {
                let token = Zeroizing::new(vault.checkpoint()?.to_hex());
                writeln!(out, "{}", token.as_str())?;
            }
            Command::Prune { .. } => return Err(Error::Unsupported),
        }
        out.flush()?;
        Ok(())
    }
}

/// Report the library's redacted error and set a failing exit status.
pub fn finish(program: &str, result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}: {error}", program);
            ExitCode::FAILURE
        }
    }
}
