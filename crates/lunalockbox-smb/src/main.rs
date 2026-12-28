#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use lunalockbox::{Error, Result};
use lunalockbox_cli::{Options, finish, parse_cli, prompt};
use lunalockbox_smb::{Location, Smb};

#[derive(Parser)]
#[command(
    version,
    about,
    mut_subcommand("prune", |command| command.hide(true)),
    after_help = "VAULT is smb://[user@]host[:port]/share/[folder/]. Use a trusted NAS requiring SMB 3 encryption.\nEnter separate vault and SMB passwords at the prompts. Pruning is local only.\nNew vaults default to v2. Use create --format v1 for older clients.\nNo independent security audit. Keep backups. See SECURITY.md."
)]
struct Cli {
    /// Enable experimental writes on a qualified SMB share.
    #[arg(long, global = true)]
    allow_writes: bool,
    #[command(flatten)]
    options: Options,
}

fn run(cli: Cli) -> Result<()> {
    let write = cli.options.remote_write(cli.allow_writes)?;
    let location = Location::parse(cli.options.location())?;
    let prepared = cli.options.prepare()?;
    let entered;
    let username = match location.username() {
        Some(name) => name,
        None => {
            entered = prompt("SMB username: ")?;
            &entered
        }
    };
    if prepared.password_matches(username) {
        return Err(Error::InvalidInput);
    }
    let password = prompt("SMB account password: ")?;
    if prepared.password_matches(&password) {
        return Err(Error::InvalidInput);
    }
    let store = if write {
        Smb::connect_writable(&location, username, &password)?
    } else {
        Smb::connect(&location, username, &password)?
    };
    drop(password);
    prepared.execute(store)
}

fn main() -> ExitCode {
    finish(env!("CARGO_BIN_NAME"), run(parse_cli()))
}
