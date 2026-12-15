"""1.0: several processes on one file, daily files, verifying many files."""

from __future__ import annotations

import json
import multiprocessing
import sys
from pathlib import Path

import pytest

from tool_logger import AuditLog, log_files, verify, verify_many
from tool_logger import log as log_module
from tool_logger.cli import main

KEY = "k" * 32


def _writer(path: str, worker: int, count: int) -> None:
    log = AuditLog(path, hmac_key=KEY)
    for i in range(count):
        log.write("call", "t", {"worker": worker, "i": i})


def test_many_processes_share_one_file(tmp_path: Path) -> None:
    path = tmp_path / "shared.jsonl"
    context = multiprocessing.get_context("spawn")
    workers = [context.Process(target=_writer, args=(str(path), w, 40)) for w in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=60)
        assert worker.exitcode == 0
    report = verify(path, key=KEY)
    assert report.ok, report.problems
    assert report.count == 160


def test_writer_continues_after_another_writer(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    first, second = AuditLog(path), AuditLog(path)
    first.write("call", "t")
    second.write("call", "t")  # second learns where the chain ends before writing
    first.write("call", "t")
    assert verify(path).ok and verify(path).count == 3
    path.unlink()  # the file was moved away: start a new chain
    first.write("call", "t")
    assert verify(path).ok and verify(path).count == 1


def test_daily_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    day = {"value": "2026-12-15"}
    monkeypatch.setattr(log_module, "_today", lambda: day["value"])
    log = AuditLog(tmp_path / "calls-{date}.jsonl")
    log.write("call", "t")
    day["value"] = "2026-12-16"
    log.write("call", "t")
    log.write("call", "t")
    files = log_files([str(tmp_path / "calls-*.jsonl")])
    assert [f.name for f in files] == ["calls-2026-12-15.jsonl", "calls-2026-12-16.jsonl"]
    reports = verify_many([tmp_path / "calls-*.jsonl", files[0]])
    assert [r.count for r in reports.values()] == [1, 2] and all(r.ok for r in reports.values())


def test_log_files_errors(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="no file matches"):
        log_files([str(tmp_path / "none-*.jsonl")])


def test_cli_many_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name in ("a", "b"):
        AuditLog(tmp_path / f"{name}.jsonl").write("call", "t")
    pattern = str(tmp_path / "*.jsonl")
    assert main(["verify", pattern]) == 0
    assert "2 files, 0 failed" in capsys.readouterr().out
    (tmp_path / "b.jsonl").write_text(json.dumps({"x": 1}) + "\n")
    assert main(["verify", pattern]) == 1
    assert f"FAIL {tmp_path / 'b.jsonl'} line 1" in capsys.readouterr().out
    assert main(["verify", pattern, "--expect-count", "1"]) == 2
    assert "exactly one file" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="fcntl is POSIX only")
def test_lock_failure_writes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    log = AuditLog(tmp_path / "a.jsonl")

    def refuse(fd: int, operation: int) -> None:
        raise OSError("locked")

    monkeypatch.setattr(fcntl, "flock", refuse)
    with pytest.raises(OSError, match="locked"):
        log.write("call", "t")
    assert not (tmp_path / "a.jsonl").exists()


def test_cli_head_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["head", str(tmp_path / "missing.jsonl")]) == 2
    assert "error:" in capsys.readouterr().err
