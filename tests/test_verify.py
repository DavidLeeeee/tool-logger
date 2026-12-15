from __future__ import annotations

import json
from pathlib import Path

import pytest

import tool_logger.verifier as verifymod
from tool_logger import AuditLog, Problem, verify

from .conftest import KEY


@pytest.fixture
def signed(tmp_path: Path) -> Path:
    log = AuditLog(tmp_path / "a.jsonl", hmac_key=KEY)
    for i in range(4):
        log.write("call", "t", {"i": i})
    return log.path


def rewrite(path: Path, edit: object) -> None:
    # Bytes, not text mode: on Windows text mode would write "\r\n", which the verifier rightly
    # reports as a changed (non-canonical) line.
    rows = path.read_bytes().decode().splitlines()
    rows = edit(rows)  # type: ignore[operator]
    path.write_bytes("".join(r + "\n" for r in rows).encode())


def messages(path: Path, **kwargs: object) -> list[str]:
    return [p.message for p in verify(path, **kwargs).problems]  # type: ignore[arg-type]


def test_clean_log_verifies(signed: Path) -> None:
    report = verify(signed, key=KEY)
    assert report.ok and report.count == 5 and report.signed == 5 and report.signatures_checked
    assert report.format == 2 and report.log_id and not report.closed
    head = report.head
    assert verify(signed, expect_head=head, expect_count=5, expect_log=report.log_id).ok


def test_edit_is_detected(signed: Path) -> None:
    def edit(rows: list[str]) -> list[str]:
        rec = json.loads(rows[1])
        rec["data"]["i"] = 99
        rows[1] = json.dumps(rec)
        return rows

    rewrite(signed, edit)
    assert any("record edited" in m for m in messages(signed))


def test_delete_reorder_and_insert_are_detected(signed: Path, tmp_path: Path) -> None:
    rewrite(signed, lambda rows: [rows[0], rows[2], rows[3]])
    assert any("seq" in m for m in messages(signed))
    other = tmp_path / "b.jsonl"
    log = AuditLog(other)
    for i in range(3):
        log.write("x", data={"i": i})
    rewrite(other, lambda rows: [rows[1], rows[0], rows[2]])
    assert any("chain broken" in m for m in messages(other))


def test_rebuilt_chain_needs_the_key(signed: Path, tmp_path: Path) -> None:
    forged = AuditLog(tmp_path / "forged.jsonl")
    for i in range(4):
        forged.write("call", "t", {"i": i})
    assert verify(forged.path).ok
    problems = messages(forged.path, key=KEY)
    assert problems.count("signature missing or invalid") == 5


def test_cut_tail_needs_an_anchor(signed: Path) -> None:
    head = verify(signed).head
    rewrite(signed, lambda rows: rows[:3])
    assert verify(signed).ok
    found = messages(signed, expect_head=head, expect_count=5)
    assert any("expected 5" in m for m in found) and any("head" in m for m in found)


def test_bad_lines(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_text('not json\n[1]\n{"v": 9}\n{"seq": 0')
    found = messages(path)
    assert "not valid JSON" in found and "not a JSON object" in found
    assert any("format version" in m for m in found) and any("incomplete" in m for m in found)


def test_empty_file(tmp_path: Path) -> None:
    """Re-review: an emptied log used to verify."""
    path = tmp_path / "a.jsonl"
    path.write_text("")
    report = verify(path)
    assert not report.ok and report.count == 0 and report.head is None
    assert [p.message for p in report.problems] == ["the log is empty (a log file always has records; it was emptied)"]


def test_problem_cap_and_str(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(verifymod, "MAX_PROBLEMS", 3)
    path = tmp_path / "a.jsonl"
    path.write_text("x\n" * 10)
    assert len(verify(path).problems) == 3
    assert str(Problem(2, "bad")) == "line 2: bad" and str(Problem(0, "bad")) == "bad"
