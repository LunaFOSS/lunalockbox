# How LunaLockbox works

A vault is a collection of encrypted objects. One file, `head.llb`,
identifies the current catalog. The catalog holds file paths, sizes and tags.
Each file has a random ID that tells us where to find its chunks.

```text
head.llb
    ├── dictionary pages     tag ID → tag name
    └── file pages           path → file ID, size, tag IDs
            └── file chunks  file ID and chunk number → contents
```

The [Rust library](crates/lunalockbox/src/vault.rs) handles encryption, search
and updates. The [CLI](crates/lunalockbox-cli/src/lib.rs) supplies arguments,
prompts and terminal output. A host application can call the same library
with its own [storage adapter](#storage-adapters).

## Opening and searching a vault

An open `Vault` holds the keys, a view of the catalog at one generation and
the storage handle. Opening authenticates the head, checks any trusted
[checkpoint](#publication-and-trust) and reads all the pages it names.
The library checks each page and the catalog as a whole. A read error stops
opening the vault without falling back to an older catalog.

Each file stores numeric tag IDs. The [search index](crates/lunalockbox/src/query/index.rs)
maps those IDs back to matching file positions. It uses sorted lists for rare
tags and bitmaps for common ones. Searches and tag counts stay in memory.
A fresh unlock downloads the catalog and rebuilds this index, so keeping a
session open saves work between queries.

Opening leaves file chunks in storage. `read_at` authenticates the chunks
covering the requested range and clears the destination buffer on error.
`verify` rechecks the stored pages and authenticates every current file.
Dropping the session releases its keys. The host owns any plaintext it copies.

## Compatibility commitment

**The v1 on-disk format is frozen.** This covers valid vaults and checkpoints
created by LunaLockbox 1.0.0 and subsequent v1 writers.
The application version and Rust API can evolve separately.

- A v1 reader must accept all three suites and preserve the meanings of paths,
  tags, file contents and checkpoints within the limits below. A v1 writer must
  keep its output readable by earlier conforming v1 readers. A valid checkpoint
  remains subject to the same 256-change continuity window.
- The version, suite IDs, password processing, key derivation, authenticated
  fields, object names, encodings, size limits and validation rules are fixed.
  Incompatible changes require a new format version. An implementation may
  reject unsafe or malformed input and must fail closed on unsupported data.
  Opening or verifying a vault never upgrades it.
- Future releases will retain v1 reading or provide a documented, tested
  offline migration path before retiring it. Migration requires explicit
  approval, preserves the source, and verifies the copy in a separate vault
  with its own checkpoint. If a security issue requires restricting v1
  operations, document the affected versions and safe recovery procedure.

The [Rust](crates/lunalockbox/tests/vector.rs) and [CLI](tests/compatibility.py)
tests use [independently generated v1 vaults](crates/lunalockbox/tests/fixtures/v1)
for each cipher.

**V2** adds literal [dictionary names](#dictionary-pages). New vaults
default to v2. Explicit v1 creation remains available for older clients.
All writes, including password changes, preserve the authenticated version.
V1-only readers reject v2 even when every label would fit v1. There is no
in-place upgrade. Use a separate v2 vault for imports that need these labels.

The two formats use the same object layout, limits, cipher suites and key
derivation labels, including the literal `LunaLockbox/v1/` strings below.
The version byte in the public identity is authenticated by the wrapped key,
head, catalog pages and file chunks. Changing that byte invalidates the vault.

## Object layout

The only mutable vault object is `head.llb`. Its encrypted manifest commits
to the current tag dictionary and file pages. Pages and file chunks are
immutable objects named with 64 lowercase hexadecimal characters. Follow
only authenticated references. Listings may include old ciphertext.

All integers are unsigned and little-endian. Offsets start at zero. `||` means
byte concatenation. A digest is 32 raw SHA-256 bytes unless explicitly hex
encoded. Reject unknown versions, invalid lengths, truncation and trailing bytes.

## Version and cipher selection

The first 24 bytes of `head.llb` form the public vault identity. The wrapped
master key authenticates these bytes.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 6 | Magic, ASCII `LLBOX` followed by a zero byte (hex `4c4c424f5800`) |
| 6 | 1 | Format version, `01` (v1) or `02` (v2) |
| 7 | 1 | Cipher identifier from the table below |
| 8 | 16 | Random salt |

One cipher applies to all records for the life of the vault. Check framing,
magic, version, cipher ID and the corresponding head length bounds before
deriving keys. Never retry with a different cipher. Authenticate the entire
head before using its contents. Cap the initial read at 2,367,672 bytes.
All sizes in the table are in bytes.

| ID | Creation option | Cipher | Overhead | Prefix | Minimum head | Maximum head |
|---|---|---|---:|---:|---:|---:|
| 1 | `chacha` (default) | XChaCha20-Poly1305 | 40 | 96 | 152 | 2,367,640 |
| 2 | `aes` | AES-256-GCM-SIV | 40 | 96 | 152 | 2,367,640 |
| 3 | `cascade` | AES-256-GCM-SIV, then XChaCha20-Poly1305 | 56 | 112 | 184 | 2,367,672 |

The prefix is `identity || wrapped_master_record`. The master key is 32 random
bytes. The complete head is `prefix || encrypted_metadata_record`. The identity,
including its salt, stays fixed. Ordinary commits reuse the prefix. A password
change authenticates the current wrapping and seals the same master key under
the replacement password with fresh randomness. Each publication seals a fresh
metadata record against the entire resulting prefix.

## Records and keys

Derive the 32-byte wrapping root from the exact password bytes (1–4,096 bytes)
and salt using Argon2id version 0x13, 65,536 KiB, three passes and four lanes.
All other purposes use the master key as their root. The AAD is the associated
data passed to each authenticated encryption operation.

| Purpose | Root | Plaintext | AAD fields concatenated in order |
|---|---|---|---|
| `wrap` | Argon2id output | Master key | `identity` |
| `head` | Master key | Generation, predecessor digests and manifest | `prefix` |
| `page` | Master key | Dictionary slots or file rows | `identity`, `kind:u8` |
| `content` | Master key | File chunk | `identity`, `file_id[32]`, `file_size:u64`, `index:u64` |

Use HKDF-Expand-SHA256 with the root as the pseudorandom key and 32 bytes
of output for each layer key. The info bytes concatenate the following fields.
Quoted strings and purpose and layer names are exact ASCII. The cipher ID
is one binary byte. The layer name is `aes` or `xchacha`.

```text
"LunaLockbox/v1/" || cipher_id || "/" || purpose || "/" || layer
```

Generate a new 24-byte random field `N` for each record encryption. Each
layer's sealed output is its ciphertext followed by its 16-byte tag.

- XChaCha20-Poly1305 uses the XChaCha layer key and all 24 bytes of `N`.
- For every AES operation, derive a 32-byte record key with HKDF-Expand-SHA256
  using the AES layer key and info `"LunaLockbox/v1/aes-record/" || N[0..12]`.
  Pass the remaining 12 bytes `N[12..24]` as the AES-256-GCM-SIV nonce.
- Cascade seals first with AES, then seals that full output, including the
  inner tag, with XChaCha. Both operations use the same AAD and field `N`.

Append `N` once after the final sealed output. For cascade, verify the outer
layer and reproduce its complete sealed output using the same inputs. Compare
the result with the stored outer ciphertext and tag in constant time before
opening the inner layer. Release plaintext only after all checks succeed.

## Metadata

The head record plaintext comprises a generation, a list of digests and the
manifest. The generation starts at one and increases by one on each publication.
Reject zero and never wrap the generation counter. The list contains exactly
`min(generation - 1, 256)` SHA-256 digests of complete preceding `head.llb`
files, newest first. Include the prefix, sealed metadata, tags and nonce.
Reject all-zero digests. Each update prepends the current digest and keeps up
to 255 of its predecessors. This rule also applies to password changes.

```text
generation:u64
repeat min(generation - 1, 256) times
    previous_head_digest[32]
dictionary_slots:u32
file_count:u32
repeat until end of record
    encrypted_page_digest[32]
    encrypted_page_length:u32
```

The slot count, file count and ordered reference list form the manifest.
Generation one requires an empty manifest with both counts zero. The first
`ceil(dictionary_slots / 2048)` references identify dictionary pages. The
remainder identify file pages in path order. Reject duplicate references,
partial records, missing pages and more than 65,536 references. A vault
with no files has no slots or pages. Otherwise, require at least one file
page and at most one per file. Check the complete manifest before reading
any page.

A reference stores the exact sealed length including tags and nonce, and the
SHA-256 digest of those complete bytes. The object name is the lowercase hex
digest. Enforce the length while reading and check the digest before opening
the record. A page contains 1 to 1,048,576 plaintext bytes. Its kind is
0 for a dictionary page and 1 for a file page. The head authenticates page
order and role. Moving unchanged pages between positions needs no resealing.

### Dictionary pages

Each `text` is a `u16` byte length followed by exactly that many UTF-8 bytes.
Preserve case, spelling and Unicode representation. Each page holds 2,048
consecutive `text` slots, except that the final page holds exactly the
remaining slots. No header or padding is present. The first slot is ID zero.
An empty slot is vacant. Retiring the last use of a name clears its slot.
Writers may reuse a vacancy in a later commit, without renumbering other IDs.

A live name is unique, referenced by at least one file and 1–256 bytes long.
Reject Unicode controls (category Cc) in both versions.

- **V1** requires nonempty colon-separated parts. Reject a leading minus,
  Unicode whitespace and any of `()|<>=`.
- **V2** permits all other characters, including leading and trailing spaces,
  parentheses, colons and query operators. Each name is stored literally.
  Quoting and escaping belong to the query and prompt parsers only.

### File pages

Each page holds one or more whole rows. Decode to the end of the page and
require exactly `file_count` rows across all pages.

```text
file_id[32]
file_size:u64
path:text
tag_count:u16
repeat tag_count times
    dictionary_id:u32
```

- Paths must be strictly increasing by UTF-8 bytes across all pages. Each file
  has a unique 32-byte random ID. A rename or tag edit preserves it.
- Paths are relative, 1–4,096 bytes, with `/` separating components of 1–255
  bytes. Reject `.` and `..` components, backslashes, colons and Unicode control
  characters. Directories are implicit. A file cannot be another file's ancestor.
- Dictionary IDs must be strictly increasing numerically within each file. Reject
  references outside the dictionary or to vacant slots. Display names in UTF-8 order.

### Limits

All of these bounds apply together. A catalog with long paths can exhaust
its path budget before reaching the file limit.

| Resource | Maximum |
|---|---:|
| Files | 8,388,608 |
| Total UTF-8 bytes in paths | 512 MiB |
| Dictionary slots, including vacancies | 4,194,304 |
| Tags on one file | 65,535 |
| Tag assignments across all files | 400,000,000 |
| Dictionary and file pages combined | 65,536 |
| Plaintext bytes in one page | 1,048,576 |

## File chunks

Split plaintext into 1,048,576-byte chunks indexed from zero. The final chunk
uses exactly the remaining length with no padding. An empty file has no chunks.
The object name is lowercase `hex(SHA256(file_id || index:u64))`.
Check the exact record length and authenticate the entire chunk before
returning any part of it. Renames and tag edits reuse the existing chunks.

## Publication and trust

A storage revision coordinates writers. Readers check any supplied checkpoint
against the authenticated head before fetching pages. Stop on authentication
failure or uncertain publication.

A [checkpoint](crates/lunalockbox/src/snapshot.rs) is the 80-character hex encoding of
`generation:u64 || SHA256(head.llb)` for one authenticated head. Reject zero
generations and all-zero digests. The CLI writes lowercase hex followed by
a newline. Keep the token on a trusted device outside the vault.

Subtract the checkpoint generation from the authenticated current generation.
Reject differences outside 0–256. At zero, the checkpoint digest must match
the current head. At a positive difference `d`, it must match the digest at
zero-based position `d - 1` in the authenticated list. A checkpoint cannot
reconstruct previous metadata.

Without a trusted checkpoint a server can replay an old head. Even with a
checkpoint a server can hide later changes or keep clients on separate
branches after their last shared checkpoint. See [Security](SECURITY.md).

## How a batch commits

`Vault::add_many` checks the proposed catalog before opening source files.
It opens each file in input order and requires exactly its declared size.
For tagged directory imports, `import_tree_tagged` matches each set of tags
to one path from the directory scan. The library opens only files found by the scan.

[`edit_many`](crates/lunalockbox/src/vault/edit.rs) resolves each source
against the original catalog and validates the final paths together. This
allows two files to exchange names. Two edits to the same source conflict.
A batch that changes nothing performs no writes.

1. Store new file chunks under fresh names.
2. Write the affected [catalog pages](crates/lunalockbox/src/pages.rs).
   A rename can affect both the old and new path ranges. Unchanged pages
   retain their ciphertext and names.
3. Publish the new head in one conditional operation. Only then does the
   session adopt the new generation.

An interrupted upload can leave unreferenced ciphertext. A failed publication
closes the session. If the reply was lost, the whole change may already be
visible. [Reopen and check the vault](README.md#backup-and-recovery) before
retrying.

## Storage adapters

A [`Store`](crates/lunalockbox/src/store/mod.rs) serves one vault. The library
passes opaque names, encrypted records with public framing and revision tokens
to the adapter. Adapter code shares the application's address space and must
be trusted. The host manages connections, credentials, transport security and
timeouts. Operations are synchronous, so keep them off the UI thread.

| Method | What the adapter must do |
|---|---|
| `read` | Validate the name within the vault. Bound the transfer while reading and reject oversized or incomplete results. |
| `head` | Return the exact head bytes and the revision from that same read. Enforce the smaller of the requested limit and `HEAD_LIMIT`. |
| `parallel_reader` | Return `Some(self)` only if independent reads of immutable objects can safely overlap and finish out of order. The default is serial. |
| `prepare_create`, `prepare_update` | Optionally reject a write early. The final publication still needs its own atomic check. |
| `create` | Create an immutable object exclusively. Never overwrite a name or use this method for the head. |
| `publish` | Atomically install a missing head for creation or replace the exact expected revision for an update. Return a fresh, nonempty revision. |

Read-only adapters implement `read` and `head` and return `Revision::read_only()`.
Use this mode whenever the store cannot guarantee conditional publication.
All writers must share the same concurrency mechanism. Checking the revision
and then writing unconditionally allows a second writer to race the update.

Return `Error::Conflict` for a rejected stale write and `Error::CommitUncertain`
if publication might have succeeded. Never automatically retry an uncertain
write. An empty or unchanged revision after publication also leaves the
outcome uncertain.

[Parallel reads](crates/lunalockbox/src/parallel.rs) use at most 16 workers for
pages or four for chunks per call, bounded by available CPUs. The caller
consumes results in order and waits for all workers, including outstanding
reads on error. The local and [SMB](README.md#smb) adapters allow parallel
reads. [WebDAV](README.md#webdav) reads serially.

## Local cleanup

Normal Unix [local sessions](crates/lunalockbox/src/store/local.rs) hold a
shared directory lock for their lifetime. A separate publication lock
serializes writers. `Local::open_for_maintenance` takes an exclusive directory
lock and locks the publication file if present. Stop all other clients and
sync tools first. Recognized SMB mounts on Linux and Android are read-only
and refuse maintenance.

On [Android FUSE](crates/lunalockbox/src/store/local/android.rs), a missing
`flock` operation (`ENOSYS`) permits an open file description lock on 64-bit
targets. It covers the same directory or publication file until close.
Contention and I/O errors never switch protocols. Exclusive directory
maintenance still requires `flock`.

If FUSE lacks no-replace rename, immutable ciphertext uses exclusive file
creation. The writer checks the file identity and length and synchronizes
the file and directory before publishing a reference. For the first head,
the writer holds `.publish.lock`, checks for an absent head without following
links, and atomically renames a fully written and synchronized temporary file.
Every writer must honor that lock. A directory sync failure after publication
requires reopening and inspecting the vault. Plaintext export retains its
strict no-replace requirement.

The [prune planner](crates/lunalockbox/src/vault/prune.rs) checks live pages
and chunks against an inventory of at most 8,388,608 reserved object names.
Only unreferenced objects of plausible size qualify. Applying the plan requires
the exact trusted checkpoint and unchanged inventory. The [sweep](crates/lunalockbox/src/store/local/maintenance.rs)
rechecks the head, lock and object identities before deleting anything.
It synchronizes the directory even after partial deletion. Incomplete cleanup
closes the session. The head stays unchanged. Dropping the plan deletes nothing.
