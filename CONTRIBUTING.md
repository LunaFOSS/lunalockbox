# Contributing

Start with the [architecture](ARCHITECTURE.md) and [security guide](SECURITY.md).
Report security issues privately. Keep changes focused and explain how to
reproduce a bug with disposable data.

## Development

Use stable Rust with rustfmt and Clippy. Run commands from the workspace root.
The default build includes the vault library and local CLI. The workspace also
includes SMB and WebDAV clients.

```sh
cargo fmt --all -- --check
for features in --all-features --no-default-features; do
    cargo clippy --locked --workspace --all-targets "$features" -- -D warnings
    cargo test --locked --workspace "$features" -- --test-threads=2
done
```

Two test threads limit locked memory use. Report quota errors without disabling
key protection. WebDAV tests need a loopback port.

## Tests

Keep unit tests beside the code they exercise. Put integration tests in the
relevant crate's `tests/` directory. Reuse [the terminal helper](tests/cli.py)
for interactive CLI tests. Exercise all three ciphers for changes to shared
encryption or storage behavior. Check interrupted writes, competing writers,
corrupt objects and recovery when changing publication.

For the [Linux checks](.github/workflows/ci.yml), install Python 3, libargon2,
libsodium and Python's `cryptography` package with AESGCMSIV support. Run as an
unprivileged user with access to a pseudo-terminal and `/proc/self/smaps`.

```sh
cargo fetch --locked
python3 -B scripts/review.py
```

After fetching dependencies the [review](scripts/review.py) runs offline. It
checks the library alone, the local CLI in debug and release, documentation,
key wiping features and v1 compatibility.

### V1 compatibility

Keep the [public fixtures](crates/lunalockbox/tests/fixtures/v1) unchanged.
Their keys and nonces are for tests only. The review regenerates the fixtures
in a temporary directory and compares every byte. The [CLI test](tests/compatibility.py)
adds a multi-chunk file, changes the password and verifies checkpoints, tags
and extracted bytes. Investigate any mismatch against the
[format commitment](ARCHITECTURE.md#compatibility-commitment). Exercise
literal tags, exact paths and timestamps with all three ciphers. Check that
unknown format versions fail closed.

### Catalog benchmarks

Run `cargo bench --locked -p lunalockbox --bench vault_scale -- --bulk`
to measure filtering, tag counts and scattered edits on a synthetic catalog
of one million empty files. Add `--smoke` for 20,000 or `--large` for two
million. File contents and remote transfer costs are outside this benchmark.

### Android storage

Linux unit tests simulate missing FUSE operations and exercise real lock
contention. Also check the library for 64-bit and 32-bit Android targets.
On a disposable Android shared-storage directory, test create, import,
reopen, competing writers, interruption and verification. Check that a
mount lacking a required lock refuses the operation safely.

### Memory checks

On Linux x86-64, run the ordinary review first. AddressSanitizer can affect
memory locking, so the two kernel checks run only in the ordinary review.

```sh
RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --target-dir target/review-asan \
  --locked --offline --target x86_64-unknown-linux-gnu -p lunalockbox -p lunalockbox-cli --all-features \
  -- --test-threads=2 --skip dedicated_key_pages_are_locked_and_excluded_from_core_dumps \
  --skip locked_key_memory_is_mandatory
```

### Storage tests

Run `sh scripts/disk_full.sh --release` for disk exhaustion. It uses a private
tmpfs and requires unprivileged user and mount namespaces. Never fill a shared
filesystem for a test.

The HTTPS test uses OpenSSL and a loopback server. The Samba tests need
`unshare`, subordinate UID and GID mappings, `ip`, `smbd`, `smbpasswd` and
`smbclient`. They create a temporary share in an isolated network namespace.

```sh
cargo build --locked --release -p lunalockbox-webdav
python3 -B crates/lunalockbox-webdav/tests/cli_https.py --release

cargo build --locked --release -p lunalockbox-cli -p lunalockbox-smb --bins --example write_probe
for test in samba interrupt writes write_cli; do
    python3 -B "crates/lunalockbox-smb/tests/$test.py" --release
done
```

For mounted SMB, use two independent Linux mounts of the same disposable
writable share. Use separate connections (`nosharesock`) and point both paths
to the same scratch directory.

```sh
LLB_TEST_SMB_A=/mnt/test-a LLB_TEST_SMB_B=/mnt/test-b \
  cargo test --locked --release -p lunalockbox --test local -- --ignored --test-threads=1 mounted_smb_
```

### Repeat the Apache check

Build the WebDAV client as above. The [Apache test](crates/lunalockbox-webdav/tests/apache.py)
requires Linux, Docker and a local `httpd:2.4` image.

```sh
python3 -B crates/lunalockbox-webdav/tests/apache.py --release
python3 -B crates/lunalockbox-webdav/tests/apache.py --release --concurrent
```

The second run uses four workers and can expose conflicting writes. Each race
must have one winner. If both requests succeed, keep that deployment read-only.

## Releases

Update the workspace version, `Cargo.lock` and [release notes](RELEASE_NOTES.md)
together. Run the relevant checks above and `cargo audit --deny warnings` with
a current advisory database. Review dependency features and warnings for each
target. Check the [notice collector](scripts/notices.py) and [supplementary
licenses](scripts/licenses) when changing dependencies. The supplements come
from the upstream revisions of
[binrw](https://github.com/jam1garner/binrw/blob/db9ef7bece9525057001edd260439fa2748287df/LICENSE)
and [smb-rs](https://github.com/JayTsu-sh/smb-rs/blob/1110653f066416d84061fa4728e7db0f07d96966/LICENSE)
(including its [additional notice](https://github.com/JayTsu-sh/smb-rs/blob/1110653f066416d84061fa4728e7db0f07d96966/LICENSE.md)).

From a clean Linux x86-64 checkout with the locked dependencies cached, Python
3.11 or newer, GNU tar, gzip and sha256sum, run

```sh
python3 -B scripts/release.py
(cd dist && sha256sum --check lunalockbox-1.0.0-SHA256SUMS)
```

Use the checksum file for the version being packaged. Test all three commands.
From the extracted source, use an empty Cargo cache and run
`cargo build --frozen --release --workspace --bins` offline. Tag the checked commit with
`v` followed by the workspace version. Include both archives and the checksum
file in the release.

## License

Contributions are licensed under the [GNU GPL version 3 only](LICENSE).
