# LunaLockbox

<img src="assets/Logo-Full.png" alt="LunaLockbox logo" width="460">

LunaLockbox stores files in an encrypted directory. You can keep your folder
structure, tag files and search across folders. For example, a search for
`winter animal:cat -draft` finds files tagged with both `winter` and
`animal:cat` and leaves out drafts.

Your device encrypts file contents, names, paths, tags and source
modification times. Searches run locally while the vault is open. Use the
command line or embed the Rust library in your application.

**LunaLockbox has had no independent security audit.** Keep independent
backups and test that you can restore them. Read [Security](SECURITY.md)
for what storage can see and how checkpoints help detect rollbacks.

## Install

Build from source with stable Rust. Run `cargo build --locked --release`
for the local command, which has no networking dependencies. To build the
optional network clients, also run
`cargo build --locked --release -p lunalockbox-smb -p lunalockbox-webdav`.
The WebDAV build needs a C compiler for AWS-LC.

## Try a local vault

From the repository root, create a vault and add a copy of this README.

```sh
llb=./target/release/lunalockbox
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

Use `list` to see all files and `search` to enter a query. Use `tags` to
count files by tag prefix, or `tags --filtered` to count only matches for
a query. Leave the prefix blank to include all tags.

| Query | Matches |
|---|---|
| `(cat AND dog) OR fish` | Files tagged with both `cat` and `dog`, plus anything tagged `fish` |
| `(project:atlas OR project:sol) -archived` | Either project, excluding archived files |
| `ext:PDF size:>=2MiB` | PDFs of at least 2 MiB |
| `folder="Family trips" modified:>=2025-01-01` | Files anywhere under that folder modified on or after that UTC date |
| `name="snow day.jpg" -tag="blue sky"` | Exact filename in any folder, excluding the exact tag `blue sky` |
| `tag:OR tag:ext:pdf` | Literal tags named `OR` and `ext:pdf` |

Negation binds first, then `AND` or a space, then `OR` or `|`. Use parentheses
for grouping. Extensions and size units ignore ASCII case. Size and date
comparisons accept `=`, `<`, `<=`, `>` and `>=`. Files without a modification
time never match a date comparison. Queries allow up to 64 KiB, 256 tokens
and 16 levels of parentheses.

Tags and paths preserve case, spaces, punctuation and Unicode spelling.
Control characters are invalid. Tags take 1–4,096 UTF-8 bytes each. At a
tags prompt, enter `winter tag="blue sky"` for two tags. Use `tag="..."`
in searches for any exact label. Inside quotes, use `\"` for a double quote
and `\\` for a backslash.

Paths are relative and use `/` between components. A path can take up to
16,384 UTF-8 bytes, with 1–1,024 bytes per component. The names `.`, `..`
and `head.llb` (any ASCII case) are reserved. Colons and backslashes are
literal. A destination filesystem may have stricter limits.

### Edit matching files

`tag` replaces one file’s tags. A blank answer clears them. `move` changes
its path and `remove` drops it from the catalog. To edit a selection, review
the query with `search`, then enter it again in a batch command.

- `tag-many` adds tags by default. Use `--mode remove` to remove specific
  tags or `--mode replace` to set the complete tag list.
- `move-many` puts each full path under a new folder. Use `--flatten` to
  keep just the filenames. Conflicts abort the batch. Add `--tags add`,
  `--tags remove` or `--tags replace` to change tags in the same operation.
- `remove-many` removes all matches. Recovery requires a backup.

Confirm the match count to commit a batch as one catalog change. These
edits leave file contents in place and preserve modification times.

### Import existing tags

On Unix, `import-tree` copies a directory into the vault. Enter shared tags
at the prompt or supply a manifest. For example, save these two lines as
`./tags.jsonl` for a collection in `./photos`.

```jsonl
{"path":"snow.jpg","tags":["winter","blue sky","example_(series)"]}
{"path":"pets/cat.jpg","tags":["animal:cat","indoors"]}
```

```sh
"$llb" import-tree ./demo-box ./photos --manifest ./tags.jsonl --dry-run
"$llb" import-tree ./demo-box ./photos --manifest ./tags.jsonl
```

Enter `collection` at both folder prompts to place the cat photo at
`collection/pets/cat.jpg`. A dry run validates paths and tags and reports
counts without uploading. Each import commits as one change.

- By default, unlisted files are imported untagged. Use `--listed-only`
  to import just the matches or `--strict` to require exact coverage.
  Listed-only mode counts and skips links, special files and entries with
  unsupported names. A vault marker still stops the scan.
- Dotfiles and hidden subfolders are included unless you pass
  `--exclude-hidden`. Empty directories are skipped. Links, special files
  and conflicting paths can prevent import.
- To tag files already in the vault, run
  `"$llb" import-tags ./demo-box ./tags.jsonl --dry-run` and enter the
  same folder. Omit `--dry-run` to apply. Tags merge by default.
  `--mode remove` and `--mode replace` affect only listed matches.
  In replace mode, an empty list clears the file’s tags.

Both commands skip and count rows with no matching file unless you pass
`--strict`. Use each matching path once. Repeated labels are deduplicated.

#### Manifest formats

Use exact relative paths and UTF-8 with an optional byte order mark.
The filename extension selects the parser.

| Extension | Layout |
|---|---|
| `.jsonl` or unrecognized | One object per line as above |
| `.json` | An array of those objects or a path map such as `{"snow.jpg":["winter","blue sky"]}` |
| `.csv`, `.tsv` | Path followed by one tag per column, e.g. `snow.jpg,winter,"snow, ice"` |
| `.txt` | Path, a tab, then tags in prompt syntax such as `winter tag="blue sky"` |

CSV and TSV ignore empty tag cells. In quoted fields, write `""` for a
literal double quote. An unquoted first nonempty row of `path,tags` or
`path,tag` (tabs for TSV) is a header. Quote `"path"` to treat it as data.
CSV, TSV and TXT allow up to 1 MiB per line.

**Manifests are plaintext.** Use a separate regular file without links
outside the source, vault and sync folders. Keep inputs unchanged during
import. Use `"$llb" export-tags ./demo-box ./exported.jsonl` to save every
vault-relative path and its tags to a new file. Leave the folder blank to
reimport that manifest at the root.

`extract-tree` writes plaintext files to a new directory. Export tags
separately. `add` and `import-tree` capture source modification times when
available. Extraction restores recorded times subject to filesystem support.
Exports refuse existing destinations and directories with a `head.llb`
marker anywhere in their resolved ancestry. See
[directory transfers](SECURITY.md#directory-transfers).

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

### Reclaim space

Old encrypted objects can remain after edits and removals. Cleanup is
manual and irreversible. Use a dedicated local Unix vault or a qualified
direct SMB or WebDAV client. Stop all other clients and sync tools and
verify a separate backup. All 64-character lowercase hexadecimal filenames
are reserved for vault objects.

```sh
"$llb" prune ./demo-box
"$llb" --expect ./trusted.pin prune ./demo-box --apply
```

Preview first. Applying requires an **exact current checkpoint** and
confirmation of the new totals. Local previews verify live data. For a
remote vault, substitute the client and URL below. Remote `--apply` also
requires `--allow-writes`. Check the [cleanup requirements](SECURITY.md#manual-cleanup)
before enabling writes.

After confirmation, a nonempty remote cleanup checks a second listing
against the plan, verifies live data and conditionally advances the vault
generation. Only then can it delete the objects selected in that plan,
checking each object’s identity. Reopen and verify with the prior checkpoint
after cleanup or any interruption. Save a fresh checkpoint after each
successful remote pass. If objects were deferred, preview again with the
new checkpoint.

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
./target/release/lunalockbox-smb --expect ./trusted.pin search "$box"
```

The first path component names the share. Omit `alice@` to enter the username
privately. Direct writes are experimental. Read the [SMB requirements](SECURITY.md#smb)
and [recovery steps](SECURITY.md#smb-recovery). For a mounted share, use a
read-only mount and the local command. Never prune a mounted share.

### WebDAV

Use a dedicated, existing HTTPS collection. Keep credentials out of the URL.

```sh
box='https://storage.example.org/dav/my-box/'
./target/release/lunalockbox-webdav --expect ./trusted.pin verify "$box"
```

For a private certificate authority, pass `--ca /trusted/ca.pem`. Writes need
[atomic conditional updates](SECURITY.md#webdav) across all server workers.
A successful connection and preflight check cannot establish this guarantee.

## Use the Rust library

The `lunalockbox` crate works with any `store::Store`. The default `local`
feature includes Unix directory storage and tree transfers. Providers can
implement `store::MaintenanceStore` for remote cleanup.

```rust
use lunalockbox::{Filter, Query, Result, Vault, store::Store};

fn photo_count(vault: &Vault<impl Store>) -> Result<usize> {
    let query = Query::from_filter(Filter::All(&[
        Filter::Folder("collection"),
        Filter::Any(&[Filter::Tag("animal:cat"), Filter::Tag("blue sky")]),
    ]))?;
    Ok(vault.select(&query)?.len())
}
```

Use `Query::parse` for text or `Query::from_filter` for literal values.
`Vault::select` evaluates once. Use `Selection::page(offset, limit)` for
path-ordered results and `tag_counts(prefix)` for counts across all matches.
Neither needs a storage request. `Entry::id` survives moves and tag edits.
`Entry::modified` returns an optional `SystemTime`. `Vault::read_at` reads
a range of file contents.

Use `Vault::add_many` with `Import::modified` for timestamped imports,
`import_tree_tagged_with` and `TreeOptions` for folders, and `import_tags` for
existing files. `Vault::edit_many` accepts mixed edits, including
`Edit::MoveAndTag`. Pass literal strings to these methods. Use
`validate_path`, `validate_tag` and `parse_tag_list` for client input.

The caller owns the password buffer. Keep a vault open to reuse its search
index. Each session loads the full catalog. The format supports up to
8,388,608 files, 65,535 tags per file and 400 million tag assignments
overall. [Aggregate limits](ARCHITECTURE.md#limits) and available memory
can constrain a vault sooner.

See [Architecture](ARCHITECTURE.md) for the format and storage contract
and [Contributing](CONTRIBUTING.md) for development and testing.

## License

LunaLockbox is licensed under the [GNU GPL version 3 only](LICENSE).
