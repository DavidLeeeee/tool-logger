from __future__ import annotations

import asyncio
import functools
import json
import math
import os
import threading
from pathlib import Path
from typing import Any

import pytest

import tool_logger.log as logmod
from tool_logger import REDACTED, AuditLog, LogError, Redactor, record_hash, verify

from .conftest import KEY


def lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_text("utf-8").splitlines()]


def entries(path: Path) -> list[dict[str, Any]]:
    """The records an app wrote (without tool-logger's own log.start / log.end)."""
    return [r for r in lines(path) if r["event"] not in ("log.start", "log.end")]


def test_records_form_a_chain(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    assert log.head == (0, "0" * 64) and not log.signed
    first = log.write("call", "get_user", {"user_id": 1})
    second = log.write("note")
    start = lines(log.path)[0]
    assert start["event"] == "log.start" and start["seq"] == 0 and start["prev"] == "0" * 64
    assert start["data"] == {"format": 2, "prev_log": None, "prev_head": None, "series": log.log_id}
    assert first["seq"] == 1 and second["seq"] == 2 and first["prev"] == start["hash"]
    assert first["log"] == second["log"] == start["log"] == log.log_id and len(log.log_id or "") == 32
    assert second["prev"] == first["hash"] and record_hash(second) == second["hash"]
    assert second["tool"] is None and second["data"] == {}
    assert "sig" not in first and "kid" not in first and first["v"] == 2
    assert log.head == (3, second["hash"])
    assert lines(log.path) == [start, first, second]
    assert verify(log.path).ok


def test_reopen_continues_the_chain(tmp_path: Path) -> None:
    path = tmp_path / "logs" / "a.jsonl"
    AuditLog(path).write("one")
    again = AuditLog(path)
    rec = again.write("two")
    assert rec["seq"] == 2 and again.log_id == rec["log"]
    report = verify(path)
    assert report.ok and report.count == 3 and report.head == rec["hash"] and report.log_id == rec["log"]


def test_signed_records(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_KEY", KEY)
    log = AuditLog(tmp_path / "a.jsonl", hmac_key_env="LOG_KEY")
    assert log.signed
    rec = log.write("call", "t")
    assert len(rec["sig"]) == 64
    assert verify(log.path, key=KEY).ok
    assert not verify(log.path, key="x" * 32).ok
    assert AuditLog(tmp_path / "b.jsonl", hmac_key=KEY.encode()).signed


def test_key_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOPE", raising=False)
    with pytest.raises(LogError, match="NOPE"):
        AuditLog(tmp_path / "a", hmac_key_env="NOPE")
    with pytest.raises(ValueError, match="not both"):
        AuditLog(tmp_path / "a", hmac_key=KEY, hmac_key_env="X")
    with pytest.raises(ValueError, match="at least 16"):
        AuditLog(tmp_path / "a", hmac_key="short")
    with pytest.raises(TypeError):
        AuditLog(tmp_path / "a", hmac_key=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="redact"):
        AuditLog(tmp_path / "a", redact="no")  # type: ignore[arg-type]


def test_redaction_and_json_safety(tmp_path: Path) -> None:
    def mask(data: dict[str, Any]) -> dict[str, Any]:
        data["email"] = "***"
        return data

    log = AuditLog(tmp_path / "a.jsonl", redact_keys=["ssn"], redact=mask, max_str=16)

    class Opaque:
        def __repr__(self) -> str:
            return "secret repr"

    rec = log.write(
        "call",
        "t",
        {
            "API_Token": "abc",
            "nested": {"password": "p", "ok": [1, 2.5, None, True]},
            "my_ssn": "123",
            "email": "a@b.c",
            "long": "x" * 40,
            "nan": math.nan,
            "blob": b"1234",
            "obj": Opaque(),
            "tuple": (1, {2}),
            3: "int key",
        },
    )
    data = rec["data"]
    assert data["API_Token"] == REDACTED and data["nested"]["password"] == REDACTED
    assert data["nested"]["ok"] == [1, 2.5, None, True]
    assert data["my_ssn"] == REDACTED and data["email"] == "***"
    assert data["long"] == "x" * 16 + "...[24 more chars]"
    assert data["nan"] == "nan" and data["blob"] == "<4 bytes>" and data["obj"] == "<Opaque>"
    assert data["tuple"] == [1, [2]] and data["3"] == "int key"
    assert "secret repr" not in log.path.read_text()


def test_redactor_limits() -> None:
    with pytest.raises(ValueError, match="max_str"):
        Redactor(max_str=3)
    deep: Any = "x"
    for _ in range(5):
        deep = [deep]
    assert Redactor(max_depth=2)(deep) == [["<too deep>"]]


def test_event_and_tool_validation(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    for bad in ("", "has space", "x" * 65, 3):
        with pytest.raises(ValueError, match="event"):
            log.write(bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="tool"):
        log.write("call", 3)  # type: ignore[arg-type]


def test_pid_in_path_and_durable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    synced: list[int] = []
    monkeypatch.setattr(logmod.os, "fsync", lambda fd: synced.append(fd))
    log = AuditLog(tmp_path / "log-{pid}.jsonl", durable=True)
    log.write("x")
    assert log.path.name == f"log-{os.getpid()}.jsonl" and len(synced) == 2  # log.start and the record


def test_damaged_tail_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    AuditLog(path).write("x")
    path.write_bytes(path.read_bytes() + b'{"seq": 1')
    with pytest.raises(LogError, match="incomplete"):
        AuditLog(path)
    for content in (
        b"not json\n",
        b"\n",
        b'{"seq": -1, "hash": "' + b"0" * 64 + b'"}\n',
        b'{"seq": 0, "hash": "zz"}\n',
    ):
        path.write_bytes(content)
        with pytest.raises(LogError, match="last record"):
            AuditLog(path)


def test_tail_reader_crosses_chunks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(logmod, "_TAIL_CHUNK", 7)
    path = tmp_path / "a.jsonl"
    first = AuditLog(path)
    for i in range(3):
        first.write("x", data={"i": i})
    assert AuditLog(path).head == first.head
    single = tmp_path / "b.jsonl"
    AuditLog(single).write("x")
    assert AuditLog(single).head[0] == 2
    monkeypatch.setattr(logmod, "_MAX_LINE", 10)
    with pytest.raises(LogError, match="longer"):
        AuditLog(path)


def test_empty_file_starts_fresh(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_bytes(b"")
    assert AuditLog(path).head == (0, "0" * 64)


def test_threads_keep_the_chain(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    workers = [threading.Thread(target=lambda: [log.write("x") for _ in range(50)]) for _ in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    report = verify(log.path)
    assert report.ok and report.count == 201


def test_record_decorator_sync(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")

    @log.record
    def get_user(user_id: str, *extra: int, token: str = "t", **more: Any) -> str:
        if user_id == "boom":
            raise KeyError(user_id)
        return f"user {user_id}"

    assert get_user("1", 5, flag=True) == "user 1"
    with pytest.raises(KeyError):
        get_user("boom")
    recs = entries(log.path)
    assert [r["event"] for r in recs] == ["call", "result", "call", "result"]
    assert recs[0]["data"]["args"] == {"user_id": "1", "extra": [5], "token": REDACTED, "flag": True}
    assert recs[1]["data"]["ok"] is True and "result" not in recs[1]["data"]
    assert recs[3]["data"] == {"ok": False, "error": "KeyError", "duration_ms": recs[3]["data"]["duration_ms"]}


def test_record_decorator_options_and_methods(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")

    class Service:
        @log.record(name="svc.lookup", include_result=True)
        def lookup(self, key: str) -> dict[str, str]:
            return {"key": key}

    assert Service().lookup("k") == {"key": "k"}
    recs = entries(log.path)
    assert recs[0]["tool"] == "svc.lookup" and recs[0]["data"]["args"] == {"key": "k"}
    assert recs[1]["data"]["result"] == {"key": "k"}
    with pytest.raises(ValueError, match="name="):
        log.record(functools.partial(print))


def test_unwritable_call_record_blocks_the_function(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    ran: list[int] = []

    @log.record
    def tool() -> None:
        ran.append(1)

    def broken(*args: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(logmod.os, "write", broken)
    with pytest.raises(OSError, match="disk full"):
        tool()
    assert ran == []


def test_record_decorator_async(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")

    @log.record(include_result=True)
    async def fetch(url: str) -> str:
        if url == "bad":
            raise RuntimeError("no")
        return "body"

    async def run() -> None:
        assert await fetch("ok") == "body"
        with pytest.raises(RuntimeError):
            await fetch("bad")

    asyncio.run(run())
    recs = entries(log.path)
    assert recs[1]["data"]["result"] == "body"
    assert recs[3]["data"]["ok"] is False and "result" not in recs[3]["data"]
    assert verify(log.path).ok
