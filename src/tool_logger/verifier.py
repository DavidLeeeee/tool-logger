"""Check a log file: every line parses, the chain is unbroken, and (with the key) every signature is valid."""

from __future__ import annotations

import glob
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tool_logger._records import FORMAT_VERSION, GENESIS, coerce_key, is_hex64, record_hash, signature_ok

MAX_PROBLEMS = 100


@dataclass(frozen=True, slots=True)
class Problem:
    line: int
    message: str

    def __str__(self) -> str:
        return f"line {self.line}: {self.message}" if self.line else self.message


@dataclass(slots=True)
class Report:
    """Result of :func:`verify`. ``ok`` is False if anything at all is wrong."""

    count: int = 0
    head: str | None = None
    signed: int = 0
    signatures_checked: bool = False
    problems: list[Problem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def add(self, line: int, message: str) -> None:
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append(Problem(line, message))


def _check_record(
    report: Report, lineno: int, raw: bytes, expect_seq: int, expect_prev: str, key: bytes | None
) -> dict[str, Any]:
    try:
        record = json.loads(raw)
    except ValueError:
        report.add(lineno, "not valid JSON")
        return {}
    if not isinstance(record, dict):
        report.add(lineno, "not a JSON object")
        return {}
    if record.get("v") != FORMAT_VERSION:
        report.add(lineno, f"unknown format version {record.get('v')!r}")
    seq = record.get("seq")
    if seq != expect_seq:
        report.add(lineno, f"seq is {seq!r}, expected {expect_seq} (a record was removed, added or moved)")
    if record.get("prev") != expect_prev:
        report.add(lineno, "prev does not match the previous record's hash (chain broken)")
    digest = record.get("hash")
    if not is_hex64(digest) or record_hash(record) != digest:
        report.add(lineno, "hash does not match the record's content (record edited)")
    if "sig" in record:
        report.signed += 1
    if key is not None and not (is_hex64(digest) and signature_ok(key, str(digest), record.get("sig"))):
        report.add(lineno, "signature missing or invalid")
    return record


def verify(
    path: str | os.PathLike[str],
    *,
    key: bytes | str | None = None,
    expect_head: str | None = None,
    expect_count: int | None = None,
) -> Report:
    """Verify a whole log file.

    Without ``key`` only the chain is checked: someone who can rewrite the file
    could rebuild a consistent chain. Pass the HMAC key, or compare with a head
    (``expect_head`` / ``expect_count``) you stored somewhere else, to rule that out.
    """
    hmac_key = coerce_key(key) if key is not None else None
    report = Report(signatures_checked=hmac_key is not None)
    prev = GENESIS
    lineno = 0
    with Path(path).open("rb") as fh:  # streamed: memory use does not grow with the file
        for raw in fh:
            lineno += 1
            if not raw.endswith(b"\n"):
                report.add(0, "the last line is incomplete (crash during a write, or the file was cut)")
            record = _check_record(report, lineno, raw.rstrip(b"\n"), lineno - 1, prev, hmac_key)
            digest = record.get("hash")
            prev = digest if isinstance(digest, str) else ""
            report.count += 1
    report.head = prev if report.count else None
    if expect_count is not None and report.count != expect_count:
        report.add(0, f"{report.count} records, expected {expect_count} (records were removed or added at the end)")
    if expect_head is not None and report.head != expect_head:
        report.add(0, "the last hash differs from the expected head (the end of the log changed)")
    return report


def log_files(patterns: Iterable[str | os.PathLike[str]]) -> list[Path]:
    """Files named by paths or glob patterns (``logs/calls-*.jsonl``), sorted, each once.

    Patterns are expanded here, so they work in shells that do not expand them (PowerShell).
    """
    found: dict[Path, None] = {}
    for pattern in patterns:
        text = os.fspath(pattern)
        if any(char in text for char in "*?["):
            matches = sorted(Path(p) for p in glob.glob(text))
            if not matches:
                raise FileNotFoundError(f"no file matches {text!r}")
            found.update(dict.fromkeys(matches))
        else:
            found[Path(text)] = None
    return list(found)


def verify_many(patterns: Iterable[str | os.PathLike[str]], *, key: bytes | str | None = None) -> dict[Path, Report]:
    """:func:`verify` for every file (per process ``{pid}``, per day ``{date}``); each has its own chain."""
    return {file: verify(file, key=key) for file in log_files(patterns)}
