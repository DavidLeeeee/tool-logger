# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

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

[Unreleased]: https://github.com/DavidLeeeee/tool-logger/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/DavidLeeeee/tool-logger/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DavidLeeeee/tool-logger/releases/tag/v0.1.0
