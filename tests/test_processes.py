"""1.0: several processes on one file, daily files, verifying many files."""

from __future__ import annotations

import json
import multiprocessing
import sys
from pathlib import Path

import pytest

from tool_logger import AuditLog, LogError, log_files, verify, verify_many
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
    assert report.count == 161  # log.start (written once) and 4 x 40 records


def test_writer_continues_after_another_writer(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    first, second = AuditLog(path), AuditLog(path)
    first.write("call", "t")
    second.write("call", "t")  # second learns where the chain ends before writing
    first.write("call", "t")
    assert verify(path).ok and verify(path).count == 4
    log_id = verify(path).log_id
    path.unlink()  # the file was moved away: start a new log
    first.write("call", "t")
    assert verify(path).ok and verify(path).count == 2 and verify(path).log_id != log_id


def test_daily_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    day = {"value": "2026-12-15"}
    monkeypatch.setattr(log_module, "_today", lambda: day["value"])
    log = AuditLog(tmp_path / "calls-{date}.jsonl")
    log.write("call", "t")
    first_log = log.log_id
    day["value"] = "2026-12-16"
    log.write("call", "t")
    log.write("call", "t")
    files = log_files([str(tmp_path / "calls-*.jsonl")])
    assert [f.name for f in files] == ["calls-2026-12-15.jsonl", "calls-2026-12-16.jsonl"]
    reports = verify_many([tmp_path / "calls-*.jsonl", files[0]])
    first, second = reports.values()
    assert [r.count for r in reports.values()] == [3, 3] and all(r.ok for r in reports.values())
    assert first.closed and not second.closed  # day one ends with log.end
    assert second.prev_log == first_log and second.prev_head == (first.count, first.head)
    assert first.series == second.series == first_log


def daily(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, days: list[str]) -> list[Path]:
    today = {"value": days[0]}
    monkeypatch.setattr(log_module, "_today", lambda: today["value"])
    log = AuditLog(tmp_path / "calls-{date}.jsonl", hmac_key=KEY)
    for value in days:
        today["value"] = value
        log.write("call", "t", {"day": value})
        log.write("call", "t", {"day": value})
    return log_files([str(tmp_path / "calls-*.jsonl")])


def test_a_missing_day_is_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = daily(tmp_path, monkeypatch, ["2026-12-14", "2026-12-15", "2026-12-16"])
    files[1].unlink()
    reports = verify_many([str(tmp_path / "calls-*.jsonl")], key=KEY)
    assert reports[files[0]].ok
    assert [str(p) for p in reports[files[2]].problems] == [
        f"the file before this one (log {reports[files[2]].prev_log}) is missing"
    ]
    assert verify_many([files[2]], key=KEY)[files[2]].ok  # alone it has nothing to compare with


def test_a_cut_end_of_an_earlier_day_is_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = daily(tmp_path, monkeypatch, ["2026-12-14", "2026-12-15"])
    rows = files[0].read_bytes().splitlines(keepends=True)
    files[0].write_bytes(b"".join(rows[:-2]))  # log.end and the last call removed: still a valid chain
    assert verify(files[0], key=KEY).ok
    reports = verify_many([str(tmp_path / "calls-*.jsonl")], key=KEY)
    assert [p.message for p in reports[files[1]].problems] == [
        f"{files[0]} does not end where this file says it ended (its end was cut or changed)"
    ]


def test_a_fresh_process_links_to_the_previous_day(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    today = {"value": "2026-12-14"}
    monkeypatch.setattr(log_module, "_today", lambda: today["value"])
    AuditLog(tmp_path / "calls-{date}.jsonl").write("call", "t")
    (tmp_path / "calls-notadate.jsonl").write_text("")  # ignored: not a date
    today["value"] = "2026-12-16"  # restarted two days later
    AuditLog(tmp_path / "calls-{date}.jsonl").write("call", "t")
    reports = verify_many([str(tmp_path / "calls-2*.jsonl")])
    first, second = reports.values()
    assert first.closed and second.prev_log == first.log_id and all(r.ok for r in reports.values())
    AuditLog(tmp_path / "calls-{date}.jsonl").write("call", "t")  # same day again: no new link
    assert verify(tmp_path / "calls-2026-12-16.jsonl").count == 3


def test_writing_to_a_closed_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    today = {"value": "2026-12-14"}
    monkeypatch.setattr(log_module, "_today", lambda: today["value"])
    late = AuditLog(tmp_path / "calls-{date}.jsonl")
    late.write("call", "t")
    today["value"] = "2026-12-15"
    AuditLog(tmp_path / "calls-{date}.jsonl").write("call", "t")  # closes day one
    today["value"] = "2026-12-14"  # a writer whose clock is behind
    with pytest.raises(LogError, match="closed"):
        late.write("call", "t")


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
