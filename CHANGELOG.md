# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [1.0.0rc1] - 2026-12-15

Release candidate for 1.0.0 (install with `pip install --pre`).

### Security

- Record format 2 (`"v": 2`). A cut beginning, an emptied file, and another log signed with the same
  key put in its place all verified. Every record now carries the file's random log id, record 0 is
  `log.start`, an empty file fails, and `--expect-log` / `expect_log` pins a file. With `{date}`
  rotation the old file ends with `log.end` and the new `log.start` names its log id and final head,
  so `verify_many` finds a deleted day or a day whose end was cut. Format 1 files still verify, and
  writing to one continues its chain (`log.start` with `"upgraded_from": 1`).
- `verify` checked the chain but not the bytes: a duplicate key placed first (which many readers take)
  or a re-serialized line passed. Each line must now be exactly its canonical form.
- Redaction looked only at key names, compared literally (`x-api-key`, `pwd` were logged). Keys are now
  compared without case and separators, more names are covered, and values are scanned for secrets
  (`Bearer …`, `password=…`, `user:password@`, JWTs, common API key formats, private keys;
  `scan_values=False` turns this off).
- The `redact` hook got the caller's own nested objects, so a hook that changed them changed the
  arguments the tool then ran with. It now gets a copy.

### Added

- Key ids: `kid` beside each signature (`hmac_key_id=`, default: a fingerprint of the key); `verify`
  takes a mapping of key id to key, and `tool-logger verify --key-env KID=NAME` (repeatable), so logs
  verify across a key change. `key_id()`, `FORMAT_VERSION`, `Report.log_id` / `format` / `closed` /
  `prev_log` / `prev_head` / `series`.
- README: the record format is specified byte for byte.

### Changed

- `tool-logger head` prints the log id as a third field. An empty file no longer verifies.
- `log.start` and `log.end` are reserved event names.

### Fixed

- Several processes writing one file broke the hash chain (each kept its own sequence), which `verify`
  then reported as tampering. Each write now takes a lock shared by all processes (standard library:
  `fcntl` / `msvcrt`) and continues from the record actually last in the file.
- `verify` streams the file; memory use no longer grows with the log.

### Added

- `{date}` in the path (UTC `YYYY-MM-DD`) starts a new file and chain every day.
- `verify_many()` and `log_files()`; `tool-logger verify` takes several files or patterns (expanded by
  tool-logger itself, so they work in PowerShell).

### Stability

From 1.0.0 this package follows Semantic Versioning; see "Stability" in the README. SECURITY.md: the previous minor release also gets security fixes for six months; deprecation and Python support rules are written down.

## [0.2.0] - 2026-12-15

### Added

- `LoggerSink` writes the decision `trail` (every gate's answer, in order) that tooljigi 0.3+ attaches,
  so the log shows why a call ran, not only which gate decided.
- `LoggerSink.receives_results` (follows `include_result`): tooljigi 0.3+ hands tool results only to
  sinks that ask for them. With tooljigi 0.3, `include_result = true` needs tool-logger 0.2.

## [0.1.0] - 2026-12-14

### Added

- `AuditLog`: append-only JSONL where every record holds the SHA-256 hash of the previous one, with optional
  HMAC-SHA256 signatures (`hmac_key` / `hmac_key_env`).
- Redaction of secret-looking keys, size limits, JSON safety, and a `redact` hook for personal data.
- `@log.record` decorator (sync and async): a "call" record before the function runs, a "result" record after.
  If the call record cannot be written, the function does not run.
- `LoggerSink` for tooljigi (`[logger]` section): decisions, approvals and results.
- `verify()` and the `tool-logger verify` / `tool-logger head` commands.

[Unreleased]: https://github.com/DavidLeeeee/tool-logger/compare/v1.0.0rc1...HEAD
[1.0.0rc1]: https://github.com/DavidLeeeee/tool-logger/compare/v0.2.0...v1.0.0rc1
[0.2.0]: https://github.com/DavidLeeeee/tool-logger/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DavidLeeeee/tool-logger/releases/tag/v0.1.0
