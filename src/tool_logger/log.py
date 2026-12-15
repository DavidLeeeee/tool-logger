"""AuditLog: an append-only JSONL file where every record is chained to the previous one."""

from __future__ import annotations

import copy
import functools
import glob
import inspect
import json
import os
import re
import secrets
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar, cast, overload

from tool_logger._records import (
    DEFAULT_REDACT_KEYS,
    END,
    FORMAT_VERSION,
    GENESIS,
    START,
    LogError,
    Redactor,
    canonical,
    check_event_name,
    check_key_id,
    coerce_key,
    is_hex64,
    is_log_id,
    key_id,
    record_hash,
    sign,
)

F = TypeVar("F", bound=Callable[..., Any])
Hook = Callable[[dict[str, Any]], Mapping[str, Any]]
_TAIL_CHUNK = 64 * 1024
_MAX_LINE = 16 * 1024 * 1024


def _now() -> str:
    return datetime.fromtimestamp(time.time(), UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _today() -> str:
    return datetime.fromtimestamp(time.time(), UTC).strftime("%Y-%m-%d")


_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class _FileLock:
    """An exclusive lock shared by every process writing one log (a ``.<name>.lock`` file beside it)."""

    def __init__(self, path: Path) -> None:
        self._path = path.with_name(f".{path.name}.lock")
        self._fd = -1

    def __enter__(self) -> _FileLock:
        self._fd = os.open(self._path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            if sys.platform == "win32":  # pragma: no cover - Windows (tested in the Windows CI job)
                import msvcrt

                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_LOCK, 1)  # retries for 10 s, then raises
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(self._fd)
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        try:
            if sys.platform == "win32":  # pragma: no cover - Windows
                import msvcrt

                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            os.close(self._fd)


def _read_last_line(path: Path) -> bytes | None:
    """The last line of the file (without its newline), or None when the file is empty."""
    with path.open("rb") as fh:
        end = fh.seek(0, os.SEEK_END)
        if end == 0:
            return None
        fh.seek(end - 1)
        if fh.read(1) != b"\n":
            raise LogError(f"{path}: the last line is incomplete (crash during a write?); run `tool-logger verify`")
        pos, buf = end - 1, b""
        while pos > 0:
            step = min(_TAIL_CHUNK, pos)
            pos -= step
            fh.seek(pos)
            buf = fh.read(step) + buf
            cut = buf.rfind(b"\n")
            if cut != -1:
                return buf[cut + 1 :]
            if len(buf) > _MAX_LINE:
                raise LogError(f"{path}: the last line is longer than {_MAX_LINE} bytes")
        return buf


class _Tail:
    """Where a file's chain ends: what the next record continues from."""

    __slots__ = ("closed", "count", "hash", "log", "version")

    def __init__(self, record: Mapping[str, Any] | None) -> None:
        record = record or {}
        self.count: int = record["seq"] + 1 if record else 0
        self.hash: str = record.get("hash", GENESIS)
        self.version: int | None = record.get("v")
        log = record.get("log")
        self.log: str | None = log if is_log_id(log) else None
        self.closed = self.version == FORMAT_VERSION and record.get("event") == END


def _last_record(path: Path) -> dict[str, Any] | None:
    line = _read_last_line(path)
    if line is None:
        return None
    try:
        record = json.loads(line)
        seq, digest = record["seq"], record["hash"]
    except (ValueError, TypeError, KeyError) as exc:
        raise LogError(f"{path}: the last record is unreadable; run `tool-logger verify`") from exc
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 or not is_hex64(digest):
        raise LogError(f"{path}: the last record has no valid seq/hash; run `tool-logger verify`")
    if record.get("v") == FORMAT_VERSION and not is_log_id(record.get("log")):
        raise LogError(f"{path}: the last record has no valid log id; run `tool-logger verify`")
    return dict(record)


def _series(path: Path) -> str | None:
    """The series id in the ``log.start`` record of a file (the first file's log id)."""
    with path.open("rb") as fh:
        for line in fh:
            try:
                record = json.loads(line)
            except ValueError:
                return None
            if isinstance(record, dict) and record.get("event") == START:
                data = record.get("data")
                series = data.get("series") if isinstance(data, dict) else None
                return series if is_log_id(series) else None
            if not (isinstance(record, dict) and record.get("v") == 1):
                return None
    return None


def _tail(path: Path) -> _Tail:
    return _Tail(_last_record(path) if path.exists() else None)


def _copy(data: Mapping[str, Any]) -> dict[str, Any]:
    """A deep copy for the redact hook; values that cannot be copied are passed as they are."""
    out: dict[str, Any] = {}
    for key, value in data.items():
        try:
            out[key] = copy.deepcopy(value)
        except Exception:
            out[key] = value
    return out


def _arguments(bound: inspect.BoundArguments) -> dict[str, Any]:
    args: dict[str, Any] = {}
    for name, value in bound.arguments.items():
        param = bound.signature.parameters[name]
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            args.update(value)
        elif param.kind is inspect.Parameter.VAR_POSITIONAL:
            args[name] = list(value)
        elif name not in ("self", "cls"):
            args[name] = value
    return args


class AuditLog:
    """Tamper-evident audit log.

    Each line is one JSON record holding the SHA-256 hash of the previous
    record, so deleting, reordering or editing a line breaks the chain. With an
    HMAC key, each record is also signed: without the key nobody can rebuild a
    valid chain after editing it.

    Every file starts with a ``log.start`` record and every record carries the file's random
    log id, so a file cut at the start, emptied, or swapped for another log signed with the
    same key does not verify.

    Several processes (web server workers) may write the same file: each write takes a lock
    shared by all of them and continues the chain from the record actually last in the file.
    ``{pid}`` in the path still gives each process its own file; ``{date}`` (UTC, ``YYYY-MM-DD``)
    starts a new file every day: the old file gets a ``log.end`` record and the new file's
    ``log.start`` names the old file's log id and final head, so ``verify_many`` notices a
    missing day or a day whose end was cut. Never rotate with tools that cut or copy-and-truncate
    the file (``logrotate copytruncate``): that breaks the chain.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        hmac_key: bytes | str | None = None,
        hmac_key_env: str | None = None,
        hmac_key_id: str | None = None,
        redact_keys: Iterable[str] = (),
        redact: Hook | None = None,
        scan_values: bool = True,
        max_str: int = 4096,
        durable: bool = False,
    ) -> None:
        if hmac_key is not None and hmac_key_env is not None:
            raise ValueError("pass hmac_key or hmac_key_env, not both")
        if hmac_key_env is not None:
            env_value = os.environ.get(hmac_key_env)
            if not env_value:
                raise LogError(f"environment variable {hmac_key_env} is not set (it holds the HMAC key)")
            hmac_key = env_value
        if redact is not None and not callable(redact):
            raise TypeError("redact must be callable")
        self._key = coerce_key(hmac_key) if hmac_key is not None else None
        if hmac_key_id is not None and self._key is None:
            raise ValueError("hmac_key_id needs an HMAC key")
        self._kid = check_key_id(hmac_key_id) if hmac_key_id is not None else (key_id(self._key) if self._key else None)
        self._template = str(path).replace("{pid}", str(os.getpid()))
        self._redactor = Redactor((*DEFAULT_REDACT_KEYS, *redact_keys), max_str=max_str, scan_values=scan_values)
        self._hook = redact
        self._durable = durable
        self._lock = threading.Lock()
        self._path = self._current_path()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._sync()

    def _current_path(self) -> Path:
        return Path(self._template.replace("{date}", _today()))

    def _sync(self) -> None:
        """Read where the chain of the current file ends (another process may have written)."""
        self._tail = _tail(self._path)
        self._size = self._path.stat().st_size if self._path.exists() else 0

    @property
    def path(self) -> Path:
        return self._path

    @property
    def signed(self) -> bool:
        return self._key is not None

    @property
    def key_id(self) -> str | None:
        """The key id written beside each signature (``None`` when unsigned)."""
        return self._kid

    @property
    def log_id(self) -> str | None:
        """The current file's log id (``None`` before its first record)."""
        return self._tail.log

    @property
    def head(self) -> tuple[int, str]:
        """``(number of records, hash of the last record)``. Store it elsewhere to detect a cut tail."""
        return self._tail.count, self._tail.hash

    def clean(self, data: Mapping[str, Any]) -> dict[str, Any]:
        """Data as it would be written: the ``redact`` hook first, then secret keys and values, size
        limits and JSON safety. The hook gets a copy: changing it never changes the caller's data."""
        raw = _copy(data)
        if self._hook is not None:
            raw = dict(self._hook(raw))
        cleaned: dict[str, Any] = self._redactor(raw)
        return cleaned

    def write(self, event: str, tool: str | None = None, data: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Append one record and return it as written."""
        check_event_name(event)
        if tool is not None and not isinstance(tool, str):
            raise TypeError("tool must be a string or None")
        body = self.clean(data or {})
        with self._lock:
            path = self._current_path()
            if path != self._path:
                self._rotate(path)
            with _FileLock(self._path):
                self._refresh()
                if self._tail.closed:
                    raise LogError(
                        f"{self._path} was closed (log.end) by another writer; are the clocks of the writers in sync?"
                    )
                if self._tail.version != FORMAT_VERSION:  # a new file, or one written by tool-logger 0.x
                    self._start(previous=self._previous())
                return self._append(event, tool, body)

    def _refresh(self) -> None:
        """Under the file lock: re-read the end if another process wrote (or the file was replaced)."""
        try:
            size = self._path.stat().st_size
        except FileNotFoundError:
            size = 0
        if size != self._size:
            self._sync()

    def _previous(self) -> Path | None:
        """With ``{date}``: the newest earlier day's file, which the new file continues."""
        if "{date}" not in self._template or self._tail.count:
            return None
        head, _, tail = self._template.partition("{date}")
        if "{date}" in tail:
            return None
        today = _today()
        days = []
        for text in glob.glob(glob.escape(head) + "*" + glob.escape(tail)):
            day = text[len(head) : len(text) - len(tail)]
            if _DATE.fullmatch(day) and day < today:
                days.append((day, Path(text)))
        return max(days)[1] if days else None

    def _rotate(self, path: Path) -> None:
        """Move to the file of a new day (the old one is closed when the new one starts)."""
        self._path = path
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._sync()

    def _close(self, path: Path) -> _Tail | None:
        """End an earlier file with ``log.end`` (once) and return its final tail."""
        with _FileLock(path):
            tail = _tail(path)
            if tail.count == 0:
                return None
            if tail.version == FORMAT_VERSION and not tail.closed:
                record = self._record(tail, END, None, {})
                self._write_line(path, record)
                tail = _Tail(record)
            return tail

    def _start(self, *, previous: Path | None) -> None:
        """Write the ``log.start`` record of the current file (the caller holds its lock)."""
        prior = self._close(previous) if previous is not None else None
        self._tail.log = secrets.token_hex(16)
        data: dict[str, Any] = {"format": FORMAT_VERSION, "prev_log": None, "prev_head": None, "series": None}
        if prior is not None and prior.log is not None and previous is not None:
            data["prev_log"] = prior.log
            data["prev_head"] = {"count": prior.count, "hash": prior.hash}
            data["series"] = _series(previous)
        data["series"] = data["series"] or self._tail.log
        if self._tail.count:  # continuing a file of tool-logger 0.x (format 1)
            data["upgraded_from"] = self._tail.version
        self._append(START, None, data)

    def _record(self, tail: _Tail, event: str, tool: str | None, body: dict[str, Any]) -> dict[str, Any]:
        record: dict[str, Any] = {
            "v": FORMAT_VERSION,
            "log": tail.log,
            "seq": tail.count,
            "ts": _now(),
            "event": event,
            "tool": tool,
            "data": body,
            "prev": tail.hash,
        }
        if self._key is not None:
            record["kid"] = self._kid
        digest = record_hash(record)
        record["hash"] = digest
        if self._key is not None:
            record["sig"] = sign(self._key, digest)
        return record

    def _write_line(self, path: Path, record: Mapping[str, Any]) -> int:
        line = canonical(record) + b"\n"
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, line)
            if self._durable:
                os.fsync(fd)
        finally:
            os.close(fd)
        return len(line)

    def _append(self, event: str, tool: str | None, body: dict[str, Any]) -> dict[str, Any]:
        """Write one record. The caller holds both the thread lock and the file lock."""
        record = self._record(self._tail, event, tool, body)
        self._size += self._write_line(self._path, record)
        self._tail = _Tail(record)
        return record

    # ---------------------------------------------------------------- decorator

    @overload
    def record(self, func: F, /) -> F: ...

    @overload
    def record(
        self, func: None = None, /, *, name: str | None = None, include_result: bool = False
    ) -> Callable[[F], F]: ...

    def record(
        self, func: Callable[..., Any] | None = None, /, *, name: str | None = None, include_result: bool = False
    ) -> Any:
        """Decorator: log each call (arguments) before it runs and its result after.

        If the "call" record cannot be written, the function does not run.
        """
        if func is not None:
            return self._wrap(func, name, include_result)
        return lambda f: self._wrap(f, name, include_result)

    def _result_data(self, start: float, error: BaseException | None, result: object, include: bool) -> dict[str, Any]:
        data: dict[str, Any] = {
            "ok": error is None,
            "error": type(error).__name__ if error is not None else None,
            "duration_ms": round((time.perf_counter() - start) * 1000, 3),
        }
        if include and error is None:
            data["result"] = result
        return data

    def _wrap(self, func: F, name: str | None, include_result: bool) -> F:
        tool = name if name is not None else getattr(func, "__name__", None)
        if not isinstance(tool, str) or not tool:
            raise ValueError("cannot tell the tool name; pass name=")
        signature = inspect.signature(func)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                self.write("call", tool, {"args": _arguments(bound)})
                start = time.perf_counter()
                try:
                    result = await func(*args, **kwargs)
                except BaseException as exc:
                    self.write("result", tool, self._result_data(start, exc, None, include_result))
                    raise
                self.write("result", tool, self._result_data(start, None, result, include_result))
                return result

            return cast(F, async_wrapper)

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            self.write("call", tool, {"args": _arguments(bound)})
            start = time.perf_counter()
            try:
                result = func(*args, **kwargs)
            except BaseException as exc:
                self.write("result", tool, self._result_data(start, exc, None, include_result))
                raise
            self.write("result", tool, self._result_data(start, None, result, include_result))
            return result

        return cast(F, sync_wrapper)
