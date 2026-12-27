# LunaLockbox 1.0.0

LunaLockbox encrypts files, paths and tags on your device. Use the local
command, connect directly to SMB or HTTPS WebDAV storage, or embed the Rust
library. You can [import tags](README.md#import-existing-tags) from a JSON
Lines file and search the unlocked catalog without sending queries to storage.

## Downloads

The Linux x86-64 archive requires glibc 2.34 or newer and libgcc. It includes
all three commands, the project source, the GPLv3 license and dependency
notices. The source archive also includes dependencies for offline builds.

Get the chosen archive and `lunalockbox-1.0.0-SHA256SUMS` through a
trusted channel. The downloads are unsigned. In the download directory, run

```sh
sha256sum --check --ignore-missing lunalockbox-1.0.0-SHA256SUMS
```

Check that the archive you intend to extract reports `OK`. For Linux, run

```sh
tar -xzf lunalockbox-1.0.0-linux-x86_64.tar.gz
cd lunalockbox-1.0.0-linux-x86_64
./bin/lunalockbox --help
```

To build offline, extract `lunalockbox-1.0.0-source.tar.gz` and run
`cargo build --frozen --release --workspace --bins` in its root directory
with stable Rust and native build tools installed.

## Compatibility and limitations

The [v1 format commitment](ARCHITECTURE.md#compatibility-commitment) covers
vaults and checkpoints for all three ciphers.

**LunaLockbox has had no independent security audit.**

- Keep [complete backups](README.md#backup-and-recovery)
  and separate trusted checkpoints. You need the vault password to restore.
- Both network clients default to read-only. Direct SMB writes are experimental.
  Keep mounted SMB read-only. WebDAV writes require a server that enforces
  atomic conditional updates even when clients write concurrently.
- The operating system must allow the library to lock key memory. See
  [Security](SECURITY.md) before choosing a storage provider or enabling writes.
