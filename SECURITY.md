# Security

LunaLockbox encrypts file contents, names, folder structure, source modification
times and tags on your device. It authenticates the catalog when you open the vault and each file
chunk before returning its contents. Run `verify` to check every current file.

**LunaLockbox has had no independent security audit.** Keep
[independent backups](README.md#backup-and-recovery) and test recovery.
See the [format commitment](ARCHITECTURE.md#compatibility-commitment)
for compatibility guarantees.

## Limits

Trust the client application, its in-process storage adapter, the operating
system, terminal and random number generator. Anyone who controls an unlocked
client can see plaintext. Anyone with the vault keys can forge changes.

The storage provider sees the vault location, opaque object names, version,
cipher, salt, sizes and access patterns. Chunks have no padding. A provider
that can group a file’s chunks can infer its exact length. Searching an open
vault makes no storage requests. Fetching the matching files reveals which
objects you read.

Storage can delete data, retain copies or replay a valid past state of the vault.
Keep a trusted checkpoint outside the vault and pass it with `--expect`.
Lockbox accepts the matching head or a descendant within 256 changes. A server
can still hide later changes or show clients different branches after their
last shared checkpoint. Never replace a disputed checkpoint with one obtained
from the suspect vault.

## Passwords and keys

Use a strong, unique vault passphrase. Anyone with a copy of the encrypted
head can try guesses offline. Resetting your storage account cannot recover a
lost vault password. Keep vault and storage credentials separate.

Argon2id processes the exact password bytes (1–4,096 bytes) with a random
salt, 64 MiB of memory, three passes and four lanes. The resulting key
material protects a random 256-bit master key. Lockbox derives separate keys
for the head, metadata pages and file contents.

Changing the password rewraps the same master key. The salt and data keys
stay fixed, open sessions stay unlocked and backups retain their original
passwords. **An old head and its password can still reveal the key for later
data.** If the key or password may have leaked, create a fresh vault on a
trusted device. Transfer the verified files and tags, protect any intermediate
plaintext and verify the new vault.

## Cipher choices

The authenticated vault header fixes one cipher choice for the entire vault.
The reader rejects unknown choices and never retries with a different cipher.

- **XChaCha20-Poly1305** is the default. Each record uses a fresh random
  24-byte nonce.
- **AES-256-GCM-SIV** uses 12 random bytes to derive a record key and another
  12 as the nonce. Review the [RustCrypto warning](https://docs.rs/aes-gcm-siv/0.12.1/aes_gcm_siv/#security-warning)
  about processors with variable-time multiplication before choosing either
  AES option.
- **Cascade** encrypts with AES first, then XChaCha, using separate layer
  keys. Both layers depend on the same password, master key, derivation code
  and random source. Cascade needs additional locked memory and temporary space.

See [Architecture](ARCHITECTURE.md) for the exact record layout and
authentication rules.

## Client memory and terminal

The library locks dedicated key pages before filling them and wipes them
before release. Failure to protect a page returns `Protection`. Each concurrent
AES operation requires a locked record key. Large catalogs can exhaust memory
even when they meet the format limits.

The decrypted catalog and search index live in ordinary process memory.
Passwords, temporary buffers and copies made by dependencies or the compiler
can reach swap, crash dumps or hibernation storage. Cleanup on drop is best
effort. Drop the vault to release its keys. Never inherit a session across a
fork. Applications must protect their own password buffers, previews and exports.

Use a private terminal. Arguments, paths, URLs and output can appear in shell
history, logs or process listings. Keep tracing and crash uploads off. Enter
one field at a time. A multiline paste can submit the first line immediately.
A forced exit can leave terminal settings changed.

## Directory transfers

Use a trusted, stable source directory. Tree imports can cross mounts and
include hidden files unless you use `--exclude-hidden`. They reject symlinks
and special files, skipping them in listed-only mode. They check imported
files for changes. Use a filesystem snapshot if you cannot stop writers.
Protect plaintext manifests and their backups. A manifest can assign labels
only to scanned or existing files.
Review counts with `--dry-run` before changing a collection.

Export to a trusted location outside vaults, shares and sync folders. A
`head.llb` marker in the destination directory or a resolved ancestor
blocks export, even if the marker is damaged or unrelated. This check cannot
identify every storage alias. The vault reserves that component in any
ASCII case. Tree extraction checks that the destination can represent
the selected paths distinctly before writing file contents.

Extracted files reveal plaintext paths, bytes and any restored modification
times. Original permissions and tags are omitted. `export-tags` separately
writes plaintext paths and tags. A crash can leave plaintext in hidden
`.export-*` files or directories. Confirm the export has stopped and identify
its staging files before removing them.

## Storage requirements

Use a dedicated vault directory and one write protocol for all clients.
A new head must become visible atomically, only if the previous revision
still matches. Independent sync folders and different write protocols cannot
coordinate this check. Local writes require coherent locks, exclusive creation,
atomic rename and durable synchronization. Protect the parent directory and
lock files against replacement.

On Android, use a dedicated folder and keep other apps and sync services
from writing to it. The [shared storage fallback](ARCHITECTURE.md#local-cleanup)
relies on all writers using the same publication lock. On FUSE mounts without
`flock`, ordinary access requires a 64-bit build with open file description
locks. Exclusive cleanup is unavailable there. A failed upload can leave a
partial, unreferenced ciphertext object. If publication is uncertain, reopen
with a trusted checkpoint and inspect the current vault before retrying.

Both network clients default to read-only. Before enabling `--allow-writes`,
test competing writers, interruptions and recovery on the exact deployment
using disposable files. Keep writes disabled if the server cannot guarantee
one winner per revision. Recheck after configuration changes.

### SMB

Require SMB 3.1.1 and transport encryption **on the NAS**. The direct adapter
uses NTLM, requires signing and rejects guest sessions. It cannot enforce the
minimum dialect or encryption itself. Use a trusted endpoint and restrict
Modify permission to intended writers.

Direct writes are experimental. All writers must use the direct adapter on
one coherent share with exclusive creation, atomic renames with and without
replacement, immediate visibility, and reliable flush and close acknowledgments.
Reserve `.llb-publish` and disable automatic cleanup of hidden files.

Keep mounted SMB read-only. On Linux and Android the local adapter refuses
writes and maintenance on recognized SMB mounts. Other filesystem layers can
hide the mount type. Only use the direct adapter for SMB cleanup. It requires
a single volume, stable file IDs and consistent timestamps. The adapter checks
identity and requests deletion through the same handle. External programs
must never edit ciphertext in place.

### WebDAV

Use a dedicated HTTPS collection. The adapter uses HTTP Basic over TLS for
authenticated access. Keep credentials out of URLs. WebDAV uses Rustls with
AWS-LC and a bundled set of Mozilla trust roots. System trust settings do
not extend that set. If you specify `--ca`, obtain the certificate
independently. It replaces the bundled roots for that invocation.
Certificate and hostname verification remain mandatory.

Writes require strong ETags, immediately consistent reads and atomic
conditional creation (`If-None-Match: *`) and replacement (`If-Match`)
across **all** server workers. Reserve `.llb-conditions` for the adapter.
Sequential checks and read-back can pass even when concurrent updates overwrite
one another. Cleanup also requires complete `Depth: 1` listings and conditional
`DELETE` with strong ETags. The adapter tests a mismatched tag on its reserved
probe. Qualify these capabilities separately before relying on them.

## Manual cleanup

Back up the entire vault, stop every client and sync tool, and check the
latest trusted checkpoint before applying a plan. Use one dedicated vault
directory. A plausible unused object with a reserved name can be deleted
even if an unrelated application put it there.

[Remote cleanup](ARCHITECTURE.md#remote-cleanup) authenticates the live data
on apply and publishes a new generation before deleting unused objects.
Stale writers must reopen. Readers, interrupted uploads and old snapshots
can lose access to objects. A server that breaks conditional publication or
presents an older view can put data at risk. Save the new checkpoint after
success. After any interruption, reopen with your previous trusted checkpoint,
verify the current vault and preview again.

## After an interrupted write

Stop writing. Preserve your inputs, the vault and the previous trusted
checkpoint. A timeout or `CommitUncertain` can mean the change succeeded but
the reply was lost. Reopen with the checkpoint, inspect paths and tags, and
run `verify` before retrying. On `Conflict`, check which change won. For an
interrupted password change, try the new password first. If authentication
fails, try the old one with the same checkpoint.

If verification fails, preserve the original and restore a complete backup
separately. Never edit or replace the head by hand. Avoid deleting objects by
age or name. Unreferenced objects can belong to another branch or an unfinished
upload. Pruning cannot securely erase previous copies.

### SMB recovery

Repeated conflicts after a disconnect can mean a stranded `.llb-publish`
file. **Never promote it to `head.llb` or assume it is abandoned because of
its age.**

1. Have the administrator block new writes and rule out active or reconnecting
   writers. If uncertain, leave the file in place.
2. Back up the whole vault, including the staging file. Verify the live vault
   against a separately trusted checkpoint and inspect recent changes. If the
   head is missing or verification fails, preserve everything. Restart an
   interrupted initial creation in a fresh empty folder.
3. Only after successful verification, with writers still blocked, move just
   `.llb-publish` to private quarantine outside the vault. Verify the unchanged
   head and data again before allowing writes.

## Report a vulnerability

Use GitHub’s **Security → Advisories → Report a vulnerability** option if
available. Otherwise ask the maintainer for a private channel without disclosing
details publicly. Include the version, platform, impact and a reproduction
using disposable files. Never send real vaults, passwords, keys, checkpoints
or private server details.
