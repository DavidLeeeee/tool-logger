from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Any

import pytest

from tool_logger import REDACTED, AuditLog, LoggerSink
from tool_logger.cli import main

from .conftest import KEY, Ctx, Decision, Event, Outcome


def rows(path: Path) -> list[dict[str, Any]]:
    """Records the sink wrote (without log.start)."""
    return [r for r in (json.loads(x) for x in path.read_text().splitlines()) if r["event"] != "log.start"]


class Verdict(StrEnum):
    ALLOW = "allow"


def test_sink_writes_decisions_and_results(tmp_path: Path) -> None:
    sink = LoggerSink(tmp_path / "a.jsonl")
    sink.emit(Event(decision=Decision(verdict=Verdict.ALLOW)))
    sink(Event(kind="result", outcome=Outcome()))
    sink.emit(Event(ctx=Ctx(phase="list", args=None)))
    first, second = rows(sink.log.path)
    assert first["event"] == "decision" and first["tool"] == "get_user"
    assert first["data"]["verdict"] == "allow" and first["data"]["gate"] == "rbac"
    assert first["data"]["principal"] == {"id": "u1", "roles": ["viewer"], "via": []}
    assert first["data"]["args"] == {"user_id": "1", "api_token": REDACTED}
    assert second["event"] == "result" and second["data"]["ok"] is True and "result" not in second["data"]
    assert "args" not in second["data"]


def test_sink_options(tmp_path: Path) -> None:
    sink = LoggerSink(AuditLog(tmp_path / "a.jsonl"), include_result=True, log_list=True)
    sink.emit(Event(ctx=Ctx(phase="list", args=None, principal=None, session=None)))
    sink.emit(Event(kind="result", outcome=Outcome(ok=False, error="KeyError", result=None)))
    sink.emit(object())
    listed, result, bare = rows(sink.log.path)
    assert listed["data"]["phase"] == "list" and listed["data"]["principal"] is None
    assert listed["data"]["args"] is None
    assert result["data"]["error"] == "KeyError" and result["data"]["result"] is None
    assert bare["event"] == "event" and bare["tool"] is None
    with pytest.raises(TypeError, match="log options"):
        LoggerSink(AuditLog(tmp_path / "b.jsonl"), durable=True)


def test_sink_from_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOOL_LOGGER_KEY", KEY)
    sink = LoggerSink.from_config(
        {
            "path": str(tmp_path / "c.jsonl"),
            "hmac_key_env": "TOOL_LOGGER_KEY",
            "redact_keys": ["ssn"],
            "include_result": True,
        }
    )
    assert sink.log.signed and sink.include_result and not sink.log_list
    assert LoggerSink.config_section == "logger"
    assert not LoggerSink.from_config({"path": str(tmp_path / "d.jsonl")}).log.signed
    with pytest.raises(ValueError, match="unknown key"):
        LoggerSink.from_config({"path": "x", "pth": "y"})
    with pytest.raises(ValueError, match="path is required"):
        LoggerSink.from_config({})


def test_cli_verify_and_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "a.jsonl"
    log = AuditLog(path, hmac_key=KEY)
    log.write("x")
    count, head = log.head
    assert main(["verify", str(path)]) == 0
    assert "signatures not checked" in capsys.readouterr().out
    monkeypatch.setenv("K", KEY)
    log_id = log.log_id or ""
    args = ["--expect-head", head, "--expect-count", str(count), "--expect-log", log_id]
    assert main(["verify", str(path), "--key-env", "K", *args]) == 0
    assert "signatures valid" in capsys.readouterr().out
    assert main(["verify", str(path), "--key-env", f"{log.key_id}=K"]) == 0
    assert main(["verify", str(path), "--key-env", "other=K"]) == 1
    assert "no key for key id" in capsys.readouterr().out
    assert main(["head", str(path)]) == 0
    assert capsys.readouterr().out.strip() == f"{count} {head} {log_id}"

    unsigned = tmp_path / "u.jsonl"
    AuditLog(unsigned).write("x")
    assert main(["verify", str(unsigned)]) == 0
    assert "unsigned log" in capsys.readouterr().out
    empty = tmp_path / "e.jsonl"
    empty.write_text("")
    assert main(["head", str(empty)]) == 1
    assert "does not verify" in capsys.readouterr().err


def test_cli_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "a.jsonl"
    path.write_text("broken\n")
    assert main(["verify", str(path)]) == 1
    assert "FAIL line 1" in capsys.readouterr().out
    assert main(["head", str(path)]) == 1
    monkeypatch.delenv("MISSING", raising=False)
    assert main(["verify", str(path), "--key-env", "MISSING"]) == 2
    assert main(["verify", str(tmp_path / "nope.jsonl")]) == 2
    monkeypatch.setenv("SHORT", "short")
    assert main(["verify", str(path), "--key-env", "SHORT"]) == 2
    with pytest.raises(SystemExit):
        main(["--version"])


def test_sink_writes_the_trail_and_asks_for_results_only_when_logging_them(tmp_path: Path) -> None:
    from dataclasses import dataclass

    @dataclass
    class Entry:
        gate: str
        verdict: str
        reason: str = ""

    @dataclass
    class TrailDecision(Decision):
        trail: tuple[Entry, ...] = ()

    sink = LoggerSink(tmp_path / "a.jsonl")
    assert sink.receives_results is False
    assert LoggerSink(tmp_path / "b.jsonl", include_result=True).receives_results is True
    trail = (Entry("kill_switch", "abstain"), Entry("rbac", "allow", "viewer.allow"))
    sink.emit(Event(decision=TrailDecision(trail=trail)))
    sink.emit(Event(decision=TrailDecision()))
    first, second = rows(sink.log.path)
    assert first["data"]["trail"] == [
        {"gate": "kill_switch", "verdict": "abstain", "reason": ""},
        {"gate": "rbac", "verdict": "allow", "reason": "viewer.allow"},
    ]
    assert "trail" not in second["data"]
