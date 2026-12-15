"""``tool-logger verify`` and ``tool-logger head``."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from tool_logger._records import key_id
from tool_logger._version import __version__
from tool_logger.verifier import Keys, Report, log_files, verify, verify_many


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tool-logger", description="Check tamper-evident tool call logs.")
    parser.add_argument("--version", action="version", version=f"tool-logger {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify", help="verify the hash chain (and signatures with --key-env)")
    check.add_argument("file", nargs="+", help="log files or patterns such as 'logs/calls-*.jsonl'")
    check.add_argument(
        "--key-env",
        metavar="[KID=]NAME",
        action="append",
        default=[],
        help="environment variable holding an HMAC key (repeat for several keys; KID= names its key id)",
    )
    check.add_argument("--expect-head", metavar="HASH", help="hash the last record must have")
    check.add_argument("--expect-count", metavar="N", type=int, help="number of records the log must have")
    check.add_argument("--expect-log", metavar="ID", help="log id the file must have")
    head = sub.add_parser("head", help="print '<records> <last hash> <log id>' to store somewhere else")
    head.add_argument("file")
    return parser


def _read_keys(specs: list[str]) -> Keys | None:
    """``NAME`` (one key, any key id) or ``KID=NAME`` pairs; several plain NAMEs use their default ids."""
    if not specs:
        return None
    keys: dict[str, str] = {}
    for spec in specs:
        kid, _, name = spec.rpartition("=")
        value = os.environ.get(name)
        if not value:
            raise ValueError(f"environment variable {name} is not set")
        if len(specs) == 1 and not kid:
            return value
        keys[kid or key_id(value.encode())] = value
    return keys


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "head":
        try:
            report = verify(args.file)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not report.ok:
            print(f"error: {args.file} does not verify; run `tool-logger verify {args.file}`", file=sys.stderr)
            return 1
        print(" ".join(str(x) for x in (report.count, report.head, report.log_id) if x is not None))
        return 0
    try:
        key = _read_keys(args.key_env)
        files = log_files(args.file)
        expects = (args.expect_head, args.expect_count, args.expect_log)
        if len(files) > 1 and any(e is not None for e in expects):
            print("error: --expect-head/--expect-count/--expect-log need exactly one file", file=sys.stderr)
            return 2
        if len(files) == 1:
            reports = {
                files[0]: verify(
                    files[0],
                    key=key,
                    expect_head=args.expect_head,
                    expect_count=args.expect_count,
                    expect_log=args.expect_log,
                )
            }
        else:
            reports = verify_many(files, key=key)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    failed = 0
    for file, report in reports.items():
        failed += _print(str(file), report, prefix=f"{file} " if len(reports) > 1 else "")
    if len(reports) > 1:
        print(f"{len(reports)} files, {failed} failed")
    return 1 if failed else 0


def _print(name: str, report: Report, *, prefix: str) -> int:
    for problem in report.problems:
        print(f"FAIL {prefix}{problem}")
    if not report.ok:
        print(f"{name}: {len(report.problems)} problem(s) in {report.count} records")
        return 1
    note = "signatures valid" if report.signatures_checked else "signatures not checked (use --key-env)"
    if not report.signatures_checked and not report.signed:
        note = "unsigned log"
    print(f"ok   {name}: {report.count} records, chain intact, {note}")
    if report.format == 1:
        print(
            "note: format 1 (tool-logger 0.x): no log id, so a cut beginning or a swapped file cannot be "
            "detected; new records are written in format 2"
        )
    print(f"head {report.head or '-'}" + (f" log {report.log_id}" if report.log_id else ""))
    return 0
