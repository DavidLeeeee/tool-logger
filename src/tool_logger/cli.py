"""``tool-logger verify`` and ``tool-logger head``."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from tool_logger._version import __version__
from tool_logger.verifier import Report, log_files, verify


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tool-logger", description="Check tamper-evident tool call logs.")
    parser.add_argument("--version", action="version", version=f"tool-logger {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify", help="verify the hash chain (and signatures with --key-env)")
    check.add_argument("file", nargs="+", help="log files or patterns such as 'logs/calls-*.jsonl'")
    check.add_argument("--key-env", metavar="NAME", help="environment variable holding the HMAC key")
    check.add_argument("--expect-head", metavar="HASH", help="hash the last record must have")
    check.add_argument("--expect-count", metavar="N", type=int, help="number of records the log must have")
    head = sub.add_parser("head", help="print '<records> <last hash>' to store somewhere else")
    head.add_argument("file")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    key = None
    if getattr(args, "key_env", None):
        key = os.environ.get(args.key_env)
        if not key:
            print(f"error: environment variable {args.key_env} is not set", file=sys.stderr)
            return 2
    if args.command == "head":
        try:
            report = verify(args.file)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not report.ok:
            print(f"error: {args.file} does not verify; run `tool-logger verify {args.file}`", file=sys.stderr)
            return 1
        print(f"{report.count} {report.head or '-'}")
        return 0
    try:
        files = log_files(args.file)
        if len(files) > 1 and (args.expect_head or args.expect_count is not None):
            print("error: --expect-head/--expect-count need exactly one file", file=sys.stderr)
            return 2
        reports = {
            file: verify(file, key=key, expect_head=args.expect_head, expect_count=args.expect_count) for file in files
        }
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
    print(f"head {report.head or '-'}")
    return 0
