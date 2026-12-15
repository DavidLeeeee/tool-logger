"""Check a log file: every line parses, the chain is unbroken, and (with the key) every signature is valid."""

from __future__ import annotations

import glob
import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tool_logger._records import (
    END,
    FORMAT_VERSION,
    GENESIS,
    START,
    canonical,
    coerce_key,
    is_hex64,
    is_log_id,
    key_id,
    record_hash,
    signature_ok,
)

MAX_PROBLEMS = 100
Keys = bytes | str | Mapping[str, bytes | str]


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
    log_id: str | None = None
    """The file's log id (format 2)."""
    format: int | None = None
    """1 for a file written only by tool-logger 0.x, 2 otherwise."""
    started: str | None = None
    """Timestamp of the ``log.start`` record."""
    prev_log: str | None = None
    """Log id of the file this one continues (``{date}`` rotation)."""
    prev_head: tuple[int, str] | None = None
    """``(records, last hash)`` the previous file had when this one started."""
    closed: bool = False
    """The file ends with ``log.end`` (a later file continues it)."""
    series: str | None = None
    """Id shared by the files of one ``{date}`` series (the first file's log id)."""

    @property
    def ok(self) -> bool:
        return not self.problems

    def add(self, line: int, message: str) -> None:
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append(Problem(line, message))


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _Duplicate(sorted({k for k in keys if keys.count(k) > 1}))
    return dict(pairs)


class _Duplicate(ValueError):
    def __init__(self, keys: list[str]) -> None:
        super().__init__(keys)
        self.keys = keys


def _key_for(keys: bytes | Mapping[str, bytes] | None, kid: object) -> bytes | None:
    if keys is None or isinstance(keys, bytes):
        return keys
    return keys.get(kid) if isinstance(kid, str) else None


class _Checker:
    """Walks one file record by record (streamed: memory does not grow with the file)."""

    def __init__(self, report: Report, keys: bytes | Mapping[str, bytes] | None) -> None:
        self.report = report
        self.keys = keys
        self.prev = GENESIS
        self.ended = False

    def line(self, lineno: int, raw: bytes) -> None:
        report = self.report
        try:
            record = json.loads(raw, object_pairs_hook=_no_duplicates)
        except _Duplicate as dup:
            report.add(lineno, f"duplicate key(s) {dup.keys} (a reader may see a forged value)")
            record = None
        except ValueError:
            report.add(lineno, "not valid JSON")
            record = None
        if not isinstance(record, dict):
            if record is not None:
                report.add(lineno, "not a JSON object")
            self.prev = ""
            return
        self.record(lineno, raw, record)

    def record(self, lineno: int, raw: bytes, record: dict[str, Any]) -> None:
        report = self.report
        try:
            same = canonical(record) == raw
        except (TypeError, ValueError):
            same = False
        if not same:
            report.add(lineno, "not in canonical form (the line was re-written or edited)")
        if self.ended:
            report.add(lineno, "record after log.end (the log was closed)")
        expect_seq = lineno - 1
        if record.get("seq") != expect_seq:
            report.add(
                lineno, f"seq is {record.get('seq')!r}, expected {expect_seq} (a record was removed, added or moved)"
            )
        if record.get("prev") != self.prev:
            report.add(lineno, "prev does not match the previous record's hash (chain broken)")
        digest = record.get("hash")
        try:
            computed: str | None = record_hash(record)
        except (TypeError, ValueError):  # NaN or Infinity: not something tool-logger writes
            computed = None
        if not is_hex64(digest) or computed != digest:
            report.add(lineno, "hash does not match the record's content (record edited)")
        self.format(lineno, record)
        if "sig" in record:
            report.signed += 1
        if self.keys is not None:
            key = _key_for(self.keys, record.get("kid"))
            if key is None:
                report.add(lineno, f"no key for key id {record.get('kid')!r}")
            elif not (is_hex64(digest) and signature_ok(key, str(digest), record.get("sig"))):
                report.add(lineno, "signature missing or invalid")
        self.prev = digest if isinstance(digest, str) else ""
        report.count += 1

    def format(self, lineno: int, record: dict[str, Any]) -> None:
        report = self.report
        version = record.get("v")
        if version == 1:
            if report.format == FORMAT_VERSION:
                report.add(lineno, "format 1 record after format 2 records")
            elif report.format is None:
                report.format = 1
            return
        if version != FORMAT_VERSION:
            report.add(lineno, f"unknown format version {version!r}")
            return
        event, log = record.get("event"), record.get("log")
        if report.format != FORMAT_VERSION:  # the first record of format 2 must start the log
            upgraded = report.format == 1
            report.format = FORMAT_VERSION
            if event != START:
                report.add(lineno, "the log does not begin with log.start (its beginning was cut)")
            else:
                self.start(lineno, record, upgraded)
            if not is_log_id(log):
                report.add(lineno, "no valid log id")
            report.log_id = log if is_log_id(log) else None
            return
        if log != report.log_id:
            report.add(lineno, "log id differs from the rest of the file (records from another log)")
        if event == START:
            report.add(lineno, "a second log.start")
        elif event == END:
            self.ended = True
            report.closed = True

    def start(self, lineno: int, record: dict[str, Any], upgraded: bool) -> None:
        report = self.report
        data = record.get("data")
        data = data if isinstance(data, dict) else {}
        report.started = record.get("ts") if isinstance(record.get("ts"), str) else None
        if upgraded != ("upgraded_from" in data):
            report.add(lineno, "log.start does not match the records before it")
        series = data.get("series")
        report.series = series if is_log_id(series) else None
        prev_log, prev_head = data.get("prev_log"), data.get("prev_head")
        if prev_log is None and prev_head is None:
            return
        count = prev_head.get("count") if isinstance(prev_head, dict) else None
        digest = prev_head.get("hash") if isinstance(prev_head, dict) else None
        if not is_log_id(prev_log) or not isinstance(count, int) or isinstance(count, bool) or not is_hex64(digest):
            report.add(lineno, "log.start names its previous log in an unreadable way")
            return
        report.prev_log, report.prev_head = prev_log, (count, str(digest))


def _keys(key: Keys | None) -> bytes | dict[str, bytes] | None:
    if key is None:
        return None
    if isinstance(key, Mapping):
        return {str(kid): coerce_key(value) for kid, value in key.items()}
    return coerce_key(key)


def verify(
    path: str | os.PathLike[str],
    *,
    key: Keys | None = None,
    expect_head: str | None = None,
    expect_count: int | None = None,
    expect_log: str | None = None,
) -> Report:
    """Verify a whole log file.

    ``key`` is the HMAC key, or a mapping of key id to key (to verify across a key change; see
    :func:`tool_logger.key_id` for the default ids). Without a key only the chain is checked:
    someone who can rewrite the file could rebuild a consistent chain. A cut end is found only by
    comparing with a head you stored elsewhere (``expect_head`` / ``expect_count``), or, for a
    file a later file continues, by :func:`verify_many`.
    """
    keys = _keys(key)
    report = Report(signatures_checked=keys is not None)
    checker = _Checker(report, keys)
    lineno = 0
    with Path(path).open("rb") as fh:
        for raw in fh:
            lineno += 1
            if not raw.endswith(b"\n"):
                report.add(0, "the last line is incomplete (crash during a write, or the file was cut)")
            checker.line(lineno, raw.rstrip(b"\n"))
    report.head = checker.prev if report.count else None
    if report.count == 0:
        report.add(0, "the log is empty (a log file always has records; it was emptied)")
    if expect_count is not None and report.count != expect_count:
        report.add(0, f"{report.count} records, expected {expect_count} (records were removed or added at the end)")
    if expect_head is not None and report.head != expect_head:
        report.add(0, "the last hash differs from the expected head (the end of the log changed)")
    if expect_log is not None and report.log_id != expect_log:
        report.add(0, f"log id is {report.log_id!r}, expected {expect_log!r} (another log file)")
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


def verify_many(patterns: Iterable[str | os.PathLike[str]], *, key: Keys | None = None) -> dict[Path, Report]:
    """:func:`verify` for every file, then the links between files.

    A file started by ``{date}`` rotation names the previous file's log id and final head. When
    that file is among the files checked, its end must match (else its end was cut or changed);
    when it is missing although an earlier file was checked, a file in the middle was removed.
    """
    reports = {file: verify(file, key=key) for file in log_files(patterns)}
    by_log = {r.log_id: (f, r) for f, r in reports.items() if r.log_id is not None}
    for report in reports.values():
        if report.prev_log is None or report.prev_head is None:
            continue
        previous = by_log.get(report.prev_log)
        if previous is not None:
            file, before = previous
            if not before.closed or (before.count, before.head) != report.prev_head:
                report.add(0, f"{file} does not end where this file says it ended (its end was cut or changed)")
            continue
        earlier = [
            r
            for r in reports.values()
            if r.series is not None and r.series == report.series and r.started and report.started
            if r.started < report.started
        ]
        if earlier:
            report.add(0, f"the file before this one (log {report.prev_log}) is missing")
    return reports


__all__ = ["Problem", "Report", "key_id", "log_files", "verify", "verify_many"]
