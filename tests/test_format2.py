"""Format 2 (re-review): log ids, log.start / log.end, key ids, canonical lines, secrets in values."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from tool_logger import AuditLog, LogError, Redactor, key_id, verify, verify_many
from tool_logger import log as log_module
from tool_logger._records import GENESIS, canonical, record_hash
from tool_logger.cli import main

from .conftest import KEY

LOG = "a" * 32


def chain(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Give hand-made records their seq, prev and hash."""
    prev = GENESIS
    out = []
    for seq, fields in enumerate(records):
        record = {"seq": seq, "ts": "2026-12-15T00:00:00.000000Z", "tool": None, "data": {}, **fields, "prev": prev}
        record["hash"] = record_hash(record)
        prev = record["hash"]
        out.append(record)
    return out


def write(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_bytes(b"".join(canonical(r) + b"\n" for r in records))
    return path


def start(**data: Any) -> dict[str, Any]:
    return {"v": 2, "log": LOG, "event": "log.start", "data": {"format": 2, **data}}


def entry(**fields: Any) -> dict[str, Any]:
    return {"v": 2, "log": LOG, "event": "call", **fields}


def problems(path: Path, **kwargs: Any) -> list[str]:
    return [p.message for p in verify(path, **kwargs).problems]


# ------------------------------------------------------------- what verify finds


def test_a_cut_beginning_is_found(tmp_path: Path) -> None:
    path = write(tmp_path / "a.jsonl", chain([entry()]))
    assert problems(path) == ["the log does not begin with log.start (its beginning was cut)"]


def test_records_from_another_log_are_found(tmp_path: Path) -> None:
    path = write(tmp_path / "a.jsonl", chain([start(), entry(log="b" * 32)]))
    assert problems(path) == ["log id differs from the rest of the file (records from another log)"]
    bad = write(tmp_path / "b.jsonl", chain([{**start(), "log": "nope"}]))
    assert problems(bad) == ["no valid log id"]


def test_structure_errors(tmp_path: Path) -> None:
    path = write(
        tmp_path / "a.jsonl",
        chain([start(), {**start(), "event": "log.start"}, entry(event="log.end"), entry(), {"v": 1, "event": "x"}]),
    )
    assert problems(path) == [
        "a second log.start",
        "record after log.end (the log was closed)",
        "record after log.end (the log was closed)",
        "format 1 record after format 2 records",
    ]


def test_start_must_match_what_came_before(tmp_path: Path) -> None:
    path = write(tmp_path / "a.jsonl", chain([start(upgraded_from=1)]))
    assert problems(path) == ["log.start does not match the records before it"]
    odd = write(tmp_path / "b.jsonl", chain([start(prev_log="x", prev_head={"count": 1, "hash": "0" * 64})]))
    assert problems(odd) == ["log.start names its previous log in an unreadable way"]
    plain = write(tmp_path / "c.jsonl", chain([{**start(), "data": "not a mapping"}]))
    assert problems(plain) == []


def test_duplicate_keys_and_non_canonical_lines(tmp_path: Path) -> None:
    """A reader that takes the first of two keys would see a value the hash does not cover."""
    [record] = chain([start()])
    line = canonical(record).decode()
    path = tmp_path / "a.jsonl"
    path.write_text('{"event":"forged",' + line[1:] + "\n")
    assert problems(path)[0] == "duplicate key(s) ['event'] (a reader may see a forged value)"
    path.write_text(json.dumps(record) + "\n")  # same content, other bytes
    assert problems(path) == ["not in canonical form (the line was re-written or edited)"]
    path.write_text(line.replace('"data":{', '"data":{"x":NaN,') + "\n")
    assert "not in canonical form (the line was re-written or edited)" in problems(path)


def test_expect_log(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    log.write("x")
    assert verify(log.path, expect_log=log.log_id).ok
    assert problems(log.path, expect_log="b" * 32) == [
        f"log id is {log.log_id!r}, expected {'b' * 32!r} (another log file)"
    ]


def test_a_log_signed_with_the_same_key_cannot_be_swapped_in(tmp_path: Path) -> None:
    first, second = AuditLog(tmp_path / "a.jsonl", hmac_key=KEY), AuditLog(tmp_path / "b.jsonl", hmac_key=KEY)
    first.write("x")
    second.write("x")
    second.path.replace(first.path)
    assert verify(first.path, key=KEY).ok  # a valid log, but not this one:
    assert not verify(first.path, key=KEY, expect_log=first.log_id).ok


# ----------------------------------------------------------------------- key ids


def test_key_ids_allow_a_key_change(tmp_path: Path) -> None:
    old, new = "o" * 32, "n" * 32
    path = tmp_path / "a.jsonl"
    AuditLog(path, hmac_key=old).write("x")
    rotated = AuditLog(path, hmac_key=new, hmac_key_id="2027")
    rotated.write("y")
    assert rotated.key_id == "2027" and AuditLog(tmp_path / "b", hmac_key=old).key_id == key_id(old.encode())
    assert verify(path, key={key_id(old.encode()): old, "2027": new}).ok
    assert problems(path, key=new).count("signature missing or invalid") == 2
    assert problems(path, key={"2027": new}) == ["no key for key id " + repr(key_id(old.encode()))] * 2
    with pytest.raises(ValueError, match="needs an HMAC key"):
        AuditLog(tmp_path / "c", hmac_key_id="x")
    with pytest.raises(ValueError, match="key id"):
        AuditLog(tmp_path / "c", hmac_key=old, hmac_key_id="has space")


# -------------------------------------------------------------- upgrading 0.x files


def v1_file(path: Path) -> Path:
    return write(path, chain([{"v": 1, "event": "call"}, {"v": 1, "event": "call"}]))


def test_a_format_1_file_still_verifies(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = v1_file(tmp_path / "old.jsonl")
    report = verify(path)
    assert report.ok and report.format == 1 and report.log_id is None
    assert main(["verify", str(path)]) == 0
    assert "note: format 1" in capsys.readouterr().out


def test_writing_to_a_format_1_file_continues_its_chain(tmp_path: Path) -> None:
    path = v1_file(tmp_path / "old.jsonl")
    log = AuditLog(path)
    record = log.write("call", "t")
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    assert [r["v"] for r in rows] == [1, 1, 2, 2]
    assert rows[2]["event"] == "log.start" and rows[2]["data"]["upgraded_from"] == 1
    report = verify(path)
    assert report.ok and report.format == 2 and report.log_id == record["log"] and report.count == 4


def test_last_record_without_log_id_is_refused(tmp_path: Path) -> None:
    path = write(tmp_path / "a.jsonl", chain([{"v": 2, "event": "call"}]))
    with pytest.raises(LogError, match="log id"):
        AuditLog(path)


# ------------------------------------------------------------ daily file edge cases


def test_previous_day_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log_module, "_today", lambda: "2026-12-16")
    (tmp_path / "e-2026-12-15.jsonl").write_text("")  # an empty earlier file: nothing to link
    AuditLog(tmp_path / "e-{date}.jsonl").write("x")
    assert verify(tmp_path / "e-2026-12-16.jsonl").prev_log is None
    v1_file(tmp_path / "o-2026-12-15.jsonl")  # a 0.x file is not closed and has no log id
    AuditLog(tmp_path / "o-{date}.jsonl").write("x")
    assert verify(tmp_path / "o-2026-12-16.jsonl").prev_log is None
    assert verify(tmp_path / "o-2026-12-15.jsonl").count == 2
    twice = tmp_path / "t-{date}-{date}.jsonl"
    AuditLog(twice).write("x")  # {date} twice: no link (cannot tell the days apart)
    assert verify(tmp_path / "t-2026-12-16-2026-12-16.jsonl").ok


def test_series_of_a_damaged_previous_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    today = {"value": "2026-12-14"}
    monkeypatch.setattr(log_module, "_today", lambda: today["value"])
    AuditLog(tmp_path / "c-{date}.jsonl").write("x")
    first = tmp_path / "c-2026-12-14.jsonl"
    rows = first.read_text().splitlines()
    first.write_text("\n".join(["garbage", *rows[1:]]) + "\n")  # log.start unreadable
    today["value"] = "2026-12-15"
    log = AuditLog(tmp_path / "c-{date}.jsonl")
    log.write("x")
    assert verify(log.path).series == log.log_id  # no series to inherit: starts its own
    assert log_module._series(write(tmp_path / "s.jsonl", chain([entry()]))) is None
    assert log_module._series(v1_file(tmp_path / "v.jsonl")) is None
    (tmp_path / "n.jsonl").write_text("")
    assert log_module._series(tmp_path / "n.jsonl") is None


def test_verify_many_with_a_lone_link(tmp_path: Path) -> None:
    prev_head = {"count": 3, "hash": "1" * 64}
    path = write(tmp_path / "a.jsonl", chain([start(prev_log="b" * 32, prev_head=prev_head)]))
    assert all(r.ok for r in verify_many([path]).values())


# ----------------------------------------------------------------------- privacy


def test_secrets_inside_values_are_hidden(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    record = log.write(
        "call",
        "http",
        {
            "headers": {"x-api-key": "k1", "Authorization": "Bearer abcdefghijk"},
            "url": "https://u:hunter2@api.example.com/v1?access_token=abc123&q=1",
            "cmd": "deploy --password hunter2 --verbose",
            "body": '{"password": "p", "user": "kim"}',
            "note": "key AKIAABCDEFGHIJKLMNOP and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
            "author": "kim",
        },
    )
    data = json.dumps(record["data"])
    for secret in ("k1", "abcdefghijk", "hunter2", "abc123", '\\"p\\"', "ABCDEFGHIJKLMNOP", "eyJzdWIiOiIxIn0"):
        assert secret not in data, secret
    assert "kim" in data and "q=1" in data and "--verbose" in data
    assert Redactor(scan_values=False)("Bearer abcdefghijk") == "Bearer abcdefghijk"


def test_the_redact_hook_gets_a_copy(tmp_path: Path) -> None:
    args = {"user": {"email": "a@b.c"}}

    def mask(data: dict[str, Any]) -> dict[str, Any]:
        data["user"]["email"] = "***"
        return data

    log = AuditLog(tmp_path / "a.jsonl", redact=mask)
    assert log.write("call", "t", args)["data"]["user"]["email"] == "***"
    assert args == {"user": {"email": "a@b.c"}}  # the tool still gets the real value
    lock = threading.Lock()  # cannot be copied: passed as it is
    seen: list[object] = []
    keep = AuditLog(tmp_path / "b.jsonl", redact=lambda data: seen.append(data["lock"]) or data)
    assert keep.write("call", "t", {"lock": lock})["data"]["lock"] == "<lock>" and seen == [lock]


def test_reserved_events(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    for event in ("log.start", "log.end"):
        with pytest.raises(ValueError, match="reserved"):
            log.write(event)
