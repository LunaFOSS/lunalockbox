# LunaLockbox 1.0.0

Build the local, direct SMB and HTTPS WebDAV clients from the
[workspace](README.md#install) or use the Rust library.

- Import files with partial tag manifests or apply tags to files already
  in a vault. Exchange tags using JSON Lines, JSON, CSV, TSV or text input
  and JSON Lines export.
- Filter by tags, file properties and source modification time. Page through
  results, count tags within a selection and combine moves with tag changes.
- Preview manual cleanup on local and supported remote storage. Applying a
  plan requires an exact trusted checkpoint.

## Compatibility and limitations

All three clients use the [v1 vault format](ARCHITECTURE.md#compatibility-commitment).

**LunaLockbox has had no independent security audit.**

- Keep [complete backups](README.md#backup-and-recovery)
  and separate trusted checkpoints. You need the vault password to restore.
- Both network clients default to read-only. Direct SMB writes are experimental.
  Keep mounted SMB read-only. WebDAV writes require a server that enforces
  atomic conditional updates even when clients write concurrently.
- The operating system must allow the library to lock key memory. See
  [Security](SECURITY.md) before choosing a storage provider or enabling writes.
