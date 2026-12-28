# LunaLockbox

<img src="assets/Logo-Full.png" alt="LunaLockbox logo" width="460">

LunaLockbox stores files in an encrypted directory. You can keep your folder
structure, tag files and search across folders. For example, a search for
`winter animal:cat -draft` finds files tagged with both `winter` and
`animal:cat` and leaves out drafts.

File contents, names, paths and tags are encrypted on your device. Searches
run locally while the vault is open. Use the command line or embed the Rust
library in your application.

**LunaLockbox has had no independent security audit.** Keep independent
backups and test that you can restore them. Read [Security](SECURITY.md)
for what storage can see and what happens if it returns an older vault.

## Install

The [Linux x86-64 release](RELEASE_NOTES.md#downloads) includes three commands
in `bin/`. Extract the archive and run `./bin/lunalockbox --help`.

To build from source, run `cargo build --locked --release` with stable Rust.
The local command is `./target/release/lunalockbox`. It has no networking
dependencies. To build the optional network clients too, run
`cargo build --locked --release -p lunalockbox-smb -p lunalockbox-webdav`.

**Vault versions.** This source tree creates v2 vaults by default. Use
`create ./demo-box --format v1` if any client still uses LunaLockbox 1.0.0.
That release can only open v1. Run `verify` with the current client to see
the format. Existing v1 vaults stay v1, including after a password change.

## Try a local vault

In the extracted release directory, create a vault and add a copy of this
README. If you built from source, set `llb=./target/release/lunalockbox`.

```sh
llb=./bin/lunalockbox
"$llb" create ./demo-box
"$llb" add ./demo-box ./README.md
```

Choose a strong, unique password. There is no password reset. At the `add`
prompts, enter `notes/guide.md` for the vault path and `project:atlas draft favorite`
for the tags. Prompts hide your input. Command arguments and terminal output
can remain visible.

```sh
"$llb" search ./demo-box
"$llb" verify ./demo-box
"$llb" extract ./demo-box ./recovered.md
cmp ./README.md ./recovered.md
```

Enter `project:atlas (draft OR review) -archived ext:md` for the search and
`notes/guide.md` for extraction. The exported file is plaintext. Choose a new
destination outside the vault. If the files match, `cmp` prints nothing.

The default cipher is XChaCha20-Poly1305. At creation, use `--cipher aes`
for AES-256-GCM-SIV or `--cipher cascade` for AES followed by XChaCha.
Changing the [cipher](SECURITY.md#cipher-choices) requires a new vault.

## Search and organize files

Use `list` to see all files and `tags` to count tags by prefix. Leave the
prefix blank to see all tags. Use `search` to enter a query.

| Query | Matches |
|---|---|
| `landscape snow -people` | Both tags and no `people` tag |
| `(project:atlas OR project:sol) -archived` | Either project, excluding archived files |
| `ext:PDF size:>=2MiB` | PDFs of at least 2 MiB |
| `tag:OR tag:ext:pdf` | Literal tags named `OR` and `ext:pdf` |
| `tag="example_(series)" -tag="blue sky"` | The exact first label, excluding the second |

Tags are case-sensitive. You choose the namespaces, such as `project:` or
`animal:`. Extensions and size units ignore ASCII case. Negation binds first,
then `AND` or a space, then `OR` or `|`. Use parentheses for grouping.

V2 accepts labels of 1–256 UTF-8 bytes, including spaces and punctuation.
Control characters are invalid. Use `tag="..."` to search for any exact
label or to enter one label containing spaces at a tags prompt. Inside
the quotes, use `\"` for a double quote and `\\` for a backslash. For
example, enter `winter tag="blue sky"` to assign two tags. V1 keeps its
[original restrictions](ARCHITECTURE.md#dictionary-pages).

`tag` replaces a file’s tags. A blank answer clears them. `move` changes a
path without uploading the file again. `remove` drops a file from the catalog.
To edit several files, use `tag-many`, `move-many` or `remove-many`. Review
the matching files before confirming. Each batch commits as one change.

### Import existing tags

On Unix, `import-tree` imports a folder and its subfolders. You can enter
shared tags at the prompt or supply a JSON Lines file from an external
tagger, database or script. For example, if `./photos` contains three files,
save the following as `./tags.jsonl`.

```jsonl
{"path":"snow.jpg","tags":["winter","blue sky","example_(series)"]}
{"path":"pets/cat.jpg","tags":["animal:cat","indoors"]}
{"path":"notes.txt","tags":[]}
```

```sh
"$llb" import-tree ./demo-box ./photos --manifest ./tags.jsonl
```

Enter `collection` at the vault folder prompt to store the cat photo as
`collection/pets/cat.jpg`. Search for `animal:cat` to find it. In the JSON
array, write each label as a regular JSON string. Only the search and prompt
syntax uses `tag="..."`. This example requires a v2 vault.

- Include each source file exactly once, including hidden files. Use `[]` for
  untagged files. Empty directories are skipped.
- Use exact relative paths with `/` separators and unique
  [tags](ARCHITECTURE.md#dictionary-pages) per file. Each UTF-8 line can
  contain up to 1 MiB of JSON. Lockbox checks the manifest before uploading.
- **The manifest is plaintext.** Keep it outside the source, vault and sync
  folders. Use a regular file without links. Keep the source and manifest
  unchanged during import.

Use `extract-tree` to export a folder to a new directory. Exports contain
plaintext files and omit tags. See [directory transfers](SECURITY.md#directory-transfers).

## Backup and recovery

Lockbox keeps one current catalog. To recover a removed file, you need a
backup. Stop all writers and sync tools, then back up the **entire vault
directory**, including hidden files. Save a checkpoint for that backup on
a trusted device outside the vault.

```sh
"$llb" checkpoint ./demo-box --save ./trusted.pin
"$llb" --expect ./trusted.pin verify ./demo-box
```

A checkpoint lets you detect a rollback. It accepts the saved state or a
descendant within 256 changes. Refresh it within that window using
`--expect ./trusted.pin checkpoint ./demo-box --save ./next.pin`.
If the check fails, stop and compare independent records.

Restore to a separate directory. Use the password and checkpoint from the
time of the backup. Run `verify` with `--expect`, then compare the restored
checkpoint with the saved token for an exact match. Check paths, tags and
extracted files before relying on the copy.

`change-password` keeps the same master key. Read [Passwords and keys](SECURITY.md#passwords-and-keys)
if a password may have leaked. After a timeout or an interrupted write,
[check what committed](SECURITY.md#after-an-interrupted-write) before retrying.

### Reclaim local space

Old encrypted objects can remain after edits and removals. Cleanup is
optional and irreversible. Use it only on a dedicated local Unix vault.
Stop all clients and sync tools, verify a separate backup and confirm that
your trusted checkpoint matches the current vault exactly.

```sh
"$llb" --expect ./trusted.pin prune ./demo-box
```

The preview verifies live data and reports what would be deleted. All
64-character lowercase hexadecimal filenames are reserved for vault objects.
If the totals are expected, repeat the command with `--apply`, review the
new totals and confirm. Run `verify` and preview again, even after a partial
cleanup. Never prune over SMB or WebDAV.

## Network storage

Use the same commands with a vault URL in place of a directory. Enter
separate vault and storage passwords at the prompts. Both clients default
to **read-only**. Only use `--allow-writes` for each change after checking
the [storage requirements](SECURITY.md#storage-requirements) on your exact
deployment. All writers must use the same protocol.

### SMB

The direct client works without a mount. Require SMB 3.1.1 and transport
encryption on the NAS. For an existing vault with a saved checkpoint, run

```sh
box='smb://alice@nas.example/photos/Test%20Vault/'
./bin/lunalockbox-smb --expect ./trusted.pin search "$box"
```

The first path component names the share. Omit `alice@` to enter the username
privately. Direct writes are experimental. Read the [SMB requirements](SECURITY.md#smb)
and [recovery steps](SECURITY.md#smb-recovery). For a mounted share, use a
read-only mount and the local command.

### WebDAV

Use a dedicated, existing HTTPS collection. Keep credentials out of the URL.

```sh
box='https://storage.example.org/dav/my-box/'
./bin/lunalockbox-webdav --expect ./trusted.pin verify "$box"
```

For a private certificate authority, pass `--ca /trusted/ca.pem`. Writes need
[atomic conditional updates](SECURITY.md#webdav) across all server workers.
A successful connection and preflight check cannot establish this guarantee.

## Use the Rust library

The `lunalockbox` crate provides the vault and query API. On Unix, the default
`local` feature includes directory storage. For example, an application can
count matching files without exposing their names in terminal output.

```rust
use lunalockbox::{Checkpoint, Query, Result, Vault, store::Local};
use std::path::Path;

fn count_photos(path: &Path, password: &[u8], trusted: Checkpoint) -> Result<usize> {
    let vault = Vault::open(Local::open(path)?, password, Some(trusted))?;
    let query = Query::parse("animal:cat ext:jpg")?;
    Ok(vault.search(&query)?.count())
}
```

`Vault::create` and `Vault::create_with_cipher` default to v2. Use
`Vault::create_with_format` to choose a version. Pass exact strings to
tag and import methods. For preflight checks use
`vault.format_version()?.validate_tag(label)`. The free `validate_tag`
function checks v2 rules. `parse_tag_list` parses interactive tag input.

The caller owns the password buffer. Keep a vault open to reuse its search
index. Each new session loads the full current catalog. Both formats allow
up to 8,388,608 files and 400 million tag assignments. [Other limits](ARCHITECTURE.md#limits)
and available memory can constrain a vault sooner.

See [Architecture](ARCHITECTURE.md) for both formats, the compatibility
commitment and how to implement a storage adapter. See [Contributing](CONTRIBUTING.md)
for development and testing.

## License

LunaLockbox is licensed under the [GNU GPL version 3 only](LICENSE).
