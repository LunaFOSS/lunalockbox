#![forbid(unsafe_code)]

use clap::Parser;
use lunalockbox::{Error, Result};
use lunalockbox_cli::{Options, bounded_file, finish, parse_cli, prompt};
use lunalockbox_webdav::WebDav;
use std::{path::PathBuf, process::ExitCode};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about,
    mut_subcommand("prune", |command| command.hide(true)),
    after_help = "VAULT is an existing HTTPS WebDAV collection. Use separate storage and vault passwords.\nNew vaults default to v2. Use create --format v1 for older clients.\nNo independent security audit. Keep backups. See SECURITY.md."
)]
struct Cli {
    /// Trust only this CA certificate for WebDAV (PEM).
    #[arg(long, global = true, value_name = "PEM")]
    ca: Option<PathBuf>,
    /// Enable writes only on deployments verified to enforce atomic conditional PUT.
    #[arg(long, global = true)]
    allow_writes: bool,
    #[command(flatten)]
    options: Options,
}

fn run(cli: Cli) -> Result<()> {
    let write = cli.options.remote_write(cli.allow_writes)?;
    let url = cli.options.location().to_owned();
    WebDav::validate_url(&url)?;
    let ca = cli
        .ca
        .as_ref()
        .map(|path| bounded_file(path, 65536))
        .transpose()?;
    let prepared = cli.options.prepare()?;
    let user = prompt("WebDAV username (blank for anonymous): ")?;
    if prepared.password_matches(&user) {
        return Err(Error::InvalidInput);
    }
    let credential = if user.is_empty() {
        Zeroizing::new(String::new())
    } else {
        prompt("WebDAV account password: ")?
    };
    if prepared.password_matches(&credential) {
        return Err(Error::InvalidInput);
    }
    let store = match ca {
        Some(pem) => WebDav::with_ca_pem(&url, &user, &credential, &pem)?,
        None => WebDav::new(&url, &user, &credential)?,
    };
    drop(credential);
    drop(user);
    prepared.execute(if write { store.allow_writes() } else { store })
}

fn main() -> ExitCode {
    finish(env!("CARGO_BIN_NAME"), run(parse_cli()))
}
