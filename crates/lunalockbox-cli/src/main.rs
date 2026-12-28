#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use lunalockbox::{Error, Result};
use lunalockbox_cli::{Options, finish, parse_cli};

#[derive(Parser)]
#[command(
    name = "lunalockbox",
    version,
    about,
    after_help = "VAULT is a filesystem directory. Sensitive fields are prompted privately.\nNew vaults default to v2. Use create --format v1 for older clients.\nNo independent security audit. Keep backups. See SECURITY.md."
)]
struct Cli {
    #[command(flatten)]
    options: Options,
}

fn run(options: Options) -> Result<()> {
    // Reject URLs before any prompts or filesystem changes.
    if options.location().contains("://") {
        return Err(Error::Unsupported);
    }
    #[cfg(unix)]
    {
        use lunalockbox::store::Local;
        let directory = options.location().to_owned();
        let create = options.creating();
        let maintenance = options.maintenance();
        let prepared = options.prepare()?;
        let store = if create {
            Local::create(directory)?
        } else if maintenance {
            Local::open_for_maintenance(directory)?
        } else {
            Local::open(directory)?
        };
        prepared.execute_local(store)
    }
    #[cfg(not(unix))]
    Err(Error::Unsupported)
}

fn main() -> ExitCode {
    finish(env!("CARGO_BIN_NAME"), run(parse_cli::<Cli>().options))
}
