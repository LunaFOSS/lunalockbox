# Working on LunaLockbox

Prioritize security, maintainability and leanness, in that order. Read
[Contributing](CONTRIBUTING.md) before making changes. For storage or encryption
work, also read [Architecture](ARCHITECTURE.md) and [Security](SECURITY.md).

## Design and safety

- Keep the Rust library usable without the CLI. Encryption, search and recovery
  belong in the library. Keep networking in optional storage adapters.
- Give storage only ciphertext, opaque names and public configuration. Keep
  plaintext out of diagnostics and persistent application caches.
- Protect raw key memory before filling it. Wipe it before release. Use
  established cryptographic implementations and preserve bounded reads and
  validation of authenticated metadata.
- Store ciphertext objects before publishing the head. If publication has an
  uncertain outcome, invalidate the session. Never repair over an I/O failure
  or silently fall back to an older state.
- Preserve the [v1 format commitment](ARCHITECTURE.md#compatibility-commitment).
  Explain any change to format compatibility, public APIs or recovery behavior.

## Validation

Follow the [test guidance](CONTRIBUTING.md#tests). Use disposable data. Check
both library and CLI builds for shared changes. For documentation edits, check
links and run changed examples where practical.

Keep public documentation focused on current behavior. Report test results,
skipped checks and platform limitations in the change summary. Distinguish
engineering checks from an independent security audit.
