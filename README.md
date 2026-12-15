# tool-logger

**Tamper-evident audit logs for AI agent tool calls.** Every line is chained to the previous one with SHA-256 and can be signed with HMAC, so a deleted, reordered or edited record is caught by `tool-logger verify`. Zero runtime dependencies.

[![PyPI](https://img.shields.io/pypi/v/tool-logger)](https://pypi.org/project/tool-logger/)
[![Python](https://img.shields.io/pypi/pyversions/tool-logger)](https://pypi.org/project/tool-logger/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

```bash
pip install tool-logger
```

Part of the [tooljigi](https://github.com/DavidLeeeee/tooljigi) family; works on its own.

## Quick start

```python
from tool_logger import AuditLog

log = AuditLog("logs/tool-calls.jsonl", hmac_key_env="TOOL_LOGGER_KEY")  # key: 16+ bytes

@log.record                      # "call" record (arguments) before, "result" record after
def delete_user(user_id: str) -> None: ...

log.write("approval", "delete_user", {"approver": "kim"})   # your own events
```

Each line looks like this (one line in the file):

```json
{"v":1,"seq":0,"ts":"2026-12-14T06:30:00.123456Z","event":"call","tool":"delete_user",
 "data":{"args":{"user_id":"7"}},"prev":"000…000","hash":"9f2c…","sig":"41ab…"}
```

```bash
tool-logger verify logs/tool-calls.jsonl --key-env TOOL_LOGGER_KEY
# ok   logs/tool-calls.jsonl: 128 records, chain intact, signatures valid
tool-logger head logs/tool-calls.jsonl        # "128 9f2c…": store it elsewhere (daily)
tool-logger verify logs/tool-calls.jsonl --expect-head 9f2c… --expect-count 128
```

## What is detected

| Change to the file | Without key | With HMAC key | With a stored head |
| --- | --- | --- | --- |
| A record edited | yes | yes | yes |
| A record deleted, inserted or moved | yes | yes | yes |
| The whole file rewritten consistently | no | **yes** | yes |
| The last records cut off | no | no | **yes** |

Use the key **and** store the head somewhere the agent cannot write (another system, a daily email, a ticket).

## Privacy

Arguments are logged, so secrets are hidden by default: keys containing `password`, `secret`, `token`, `api_key`, `authorization`, `cookie`, `private_key`, `credential` become `[REDACTED]`. Add your own with `redact_keys=["ssn"]`, or mask personal data with a hook:

```python
log = AuditLog("audit.jsonl", redact=lambda data: {**data, "email": "***"})
```

Long strings are cut (`max_str=4096`), objects that are not JSON become `<TypeName>` (never their `repr`), results are not logged unless `include_result=True` (with tooljigi 0.3+, only then does tooljigi hand results to the sink at all). With tooljigi 0.3+ each decision also records its `trail`: every gate's answer in order, so the log shows why a call ran.

## With tooljigi

```toml
# tooljigi.toml
[logger]
path = "logs/tool-calls.jsonl"
hmac_key_env = "TOOL_LOGGER_KEY"
# redact_keys = ["ssn"]   include_result = false   log_list = false   durable = false
```

```python
from tooljigi import Jigi
from tool_logger import LoggerSink

jigi = Jigi.from_file("tooljigi.toml", gates=[...], sinks=[LoggerSink])
```

Every decision (who, which tool, which arguments, which gate decided and why, approvals included) and every result (ok, error type, duration) is written.

## Notes

- **Several processes, one file.** Web server workers may share a file: each write takes a lock shared by all processes (a `.<name>.lock` file beside the log) and continues the chain from the record actually last in the file. `{pid}` in the path still gives each process its own file.
- **One file per day.** `{date}` in the path (`logs/calls-{date}.jsonl`, UTC) starts a new file and chain every day. Do not rotate with tools that cut or copy-and-truncate the file (`logrotate copytruncate`): that breaks the chain.
- **Verify many files.** `tool-logger verify "logs/calls-*.jsonl"` (the pattern is expanded by tool-logger, so it works in PowerShell too), or `verify_many([...])` in code. Verification streams the file: memory use does not grow with the log.
- **Fail closed.** If `@log.record` cannot write the "call" record, the function does not run. A damaged last line stops `AuditLog` from opening the file until you run `verify`.
- `durable=True` calls `fsync` after every record.
- Planned: Ed25519 signatures and RFC 3161 timestamps as a `[sign]` extra.

OWASP Top 10 for Agentic Applications: evidence for investigating **ASI02** (tool misuse) and **ASI10** (rogue agents).

## Stability

From 1.0.0 this package follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, plus the `[logger]` section, the log record format and the `tool-logger` CLI. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release of the current major version (see [SECURITY.md](SECURITY.md)).

## License

[Apache-2.0](LICENSE)
