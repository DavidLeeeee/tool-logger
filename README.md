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
{"data":{"args":{"user_id":"7"}},"event":"call","hash":"9f2c…","kid":"k:891a…","log":"b3e4…",
 "prev":"48ce…","seq":1,"sig":"41ab…","tool":"delete_user","ts":"2026-12-14T06:30:00.123456Z","v":2}
```

```bash
tool-logger verify logs/tool-calls.jsonl --key-env TOOL_LOGGER_KEY
# ok   logs/tool-calls.jsonl: 128 records, chain intact, signatures valid
tool-logger head logs/tool-calls.jsonl        # "128 9f2c… b3e4…": store it elsewhere (daily)
tool-logger verify logs/tool-calls.jsonl --expect-head 9f2c… --expect-count 128 --expect-log b3e4…
```

## What is detected

| Change to the file | Without key | With HMAC key | With a stored head |
| --- | --- | --- | --- |
| A record edited, or a line re-written (duplicate keys, other spacing) | yes | yes | yes |
| A record deleted, inserted or moved | yes | yes | yes |
| The beginning cut off, or the file emptied | yes | yes | yes |
| The whole file rewritten consistently | no | **yes** | yes |
| Another log signed with the same key put in its place | no | no | **yes** (`--expect-log`) |
| The last records cut off | no | no | **yes** |
| The end of an earlier day cut off, or a day's file deleted (`{date}`) | yes, with `verify_many` | yes | yes |

Use the key **and** store the head somewhere the agent cannot write (another system, a daily email, a ticket): only the head of the newest file needs storing, because each day's file records where the previous one ended.

## Record format

The format is part of the public API and versioned (`"v": 2`); tool-logger 1.x verifies every file it ever wrote.

- One JSON object per line, UTF-8, keys sorted, no spaces (`separators=(",", ":")`), no `NaN`/`Infinity`, each line ending in `\n`. `verify` checks that every line is exactly these bytes, so a line re-written in another form (or with a duplicate key a reader might take) fails.
- Fields: `v` (2), `log` (32 hex digits, random per file), `seq` (0, 1, 2, …), `ts` (UTC, microseconds), `event`, `tool` (string or null), `data` (object), `prev` (the previous record's `hash`; 64 zeros for the first), `hash`, and with a key `kid` and `sig`.
- `hash` = SHA-256 (hex) of the record's canonical bytes without `hash` and `sig`. `sig` = HMAC-SHA256 (hex) of `"tool-logger/v1:" + hash` with the key; `kid` names the key (by default `k:` + the first 16 hex digits of SHA-256(`"tool-logger/kid:"` + key), which does not reveal it). `kid` is covered by `hash`.
- Record 0 is `log.start` with `data` = `{"format": 2, "series": …, "prev_log": …, "prev_head": {"count": …, "hash": …}}` (the `prev_*` fields name the file this one continues, or are null). A file closed by `{date}` rotation ends with `log.end`. Both event names are reserved.
- Files written by tool-logger 0.x (`"v": 1`, no `log`, no `log.start`) still verify; writing to such a file continues its chain with a `log.start` (`"upgraded_from": 1`) and format 2 records.

## Privacy

Arguments are logged, so secrets are hidden by default:

- **Keys** containing `password`, `passwd`, `pwd`, `secret`, `token`, `apikey`, `accesskey`, `authorization`, `bearer`, `cookie`, `privatekey`, `credential`, `sessionid` or `jwt` become `[REDACTED]`. Case and separators are ignored: `x-api-key`, `API_KEY` and `apiKey` all match. Add your own with `redact_keys=["ssn"]`.
- **Values** are scanned too (`scan_values=True`, the default): `Bearer …` and `Basic …`, `password=…` / `access_token=…` / `"api_key": "…"` in URLs, forms and JSON text, `--password …` on command lines, `user:password@` in URLs, JWTs, AWS / GitHub / OpenAI / Stripe / Slack key formats and private key blocks.
- A **hook** masks anything else (it gets a copy: changing it never changes what the tool receives):

```python
log = AuditLog("audit.jsonl", redact=lambda data: {**data, "email": "***"})
```

Redaction is a safety net, not a guarantee: a secret in a shape none of these rules know is logged. Keep secrets out of tool arguments where you can.

Long strings are cut (`max_str=4096`), objects that are not JSON become `<TypeName>` (never their `repr`), results are not logged unless `include_result=True` (with tooljigi 0.3+, only then does tooljigi hand results to the sink at all). With tooljigi 0.3+ each decision also records its `trail`: every gate's answer in order, so the log shows why a call ran.

## With tooljigi

```toml
# tooljigi.toml
[logger]
path = "logs/tool-calls.jsonl"
hmac_key_env = "TOOL_LOGGER_KEY"
# hmac_key_id = "2027-01"   redact_keys = ["ssn"]   scan_values = true
# include_result = false   log_list = false   durable = false
```

```python
from tooljigi import Jigi
from tool_logger import LoggerSink

jigi = Jigi.from_file("tooljigi.toml", gates=[...], sinks=[LoggerSink])
```

Every decision (who, which tool, which arguments, which gate decided and why, approvals included) and every result (ok, error type, duration) is written.

## Notes

- **Several processes, one file.** Web server workers may share a file: each write takes a lock shared by all processes (a `.<name>.lock` file beside the log) and continues the chain from the record actually last in the file. `{pid}` in the path still gives each process its own file.
- **One file per day.** `{date}` in the path (`logs/calls-{date}.jsonl`, UTC) starts a new file every day. The old file gets a `log.end` record and the new file's `log.start` names it and its final head, so `tool-logger verify "logs/calls-*.jsonl"` notices a deleted day or a day whose end was cut. All writers must have the same clock (a writer that still writes to a closed day gets an error). Do not rotate with tools that cut or copy-and-truncate the file (`logrotate copytruncate`): that breaks the chain.
- **Changing the key.** Give each key an id (`hmac_key_id="2027-01"`, or the default fingerprint) and verify with all of them: `tool-logger verify audit.jsonl --key-env 2026-12=OLD_KEY --key-env 2027-01=NEW_KEY` (or `verify(path, key={"2026-12": old, "2027-01": new})`).
- **Verify many files.** `tool-logger verify "logs/calls-*.jsonl"` (the pattern is expanded by tool-logger, so it works in PowerShell too), or `verify_many([...])` in code. Verification streams the file: memory use does not grow with the log.
- **Fail closed.** If `@log.record` cannot write the "call" record, the function does not run. A damaged last line stops `AuditLog` from opening the file until you run `verify`.
- `durable=True` calls `fsync` after every record.
- Planned: Ed25519 signatures and RFC 3161 timestamps as a `[sign]` extra.

OWASP Top 10 for Agentic Applications: evidence for investigating **ASI02** (tool misuse) and **ASI10** (rogue agents).

## Stability

From 1.0.0 this package follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, plus the `[logger]` section, the log record format and the `tool-logger` CLI. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release, and for six months to the one before it (see [SECURITY.md](SECURITY.md)).

## License

[Apache-2.0](LICENSE)
