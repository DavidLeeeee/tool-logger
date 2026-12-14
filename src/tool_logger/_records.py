"""Record format: canonical JSON, the SHA-256 hash chain and HMAC signatures."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections.abc import Iterable, Mapping
from typing import Any

FORMAT_VERSION = 1
GENESIS = "0" * 64
_SIG_DOMAIN = b"tool-logger/v1:"
MIN_KEY_BYTES = 16
_EVENT_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")

DEFAULT_REDACT_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "credential",
)
REDACTED = "[REDACTED]"


class LogError(Exception):
    """The audit log cannot be written or read safely."""


def canonical(obj: Mapping[str, Any]) -> bytes:
    """The exact bytes that are hashed: sorted keys, no spaces, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def record_hash(record: Mapping[str, Any]) -> str:
    """SHA-256 of the record without its own ``hash`` and ``sig`` fields."""
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canonical(body)).hexdigest()


def sign(key: bytes, digest: str) -> str:
    return hmac.new(key, _SIG_DOMAIN + digest.encode(), hashlib.sha256).hexdigest()


def signature_ok(key: bytes, digest: str, sig: object) -> bool:
    return isinstance(sig, str) and hmac.compare_digest(sign(key, digest), sig)


def is_hex64(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def check_event_name(event: object) -> str:
    if not isinstance(event, str) or not _EVENT_NAME.fullmatch(event):
        raise ValueError(f"event must be 1-64 characters of A-Z a-z 0-9 _ . : -, got {event!r}")
    return event


def coerce_key(key: bytes | str) -> bytes:
    raw = key.encode() if isinstance(key, str) else key
    if not isinstance(raw, bytes):
        raise TypeError("hmac key must be bytes or str")
    if len(raw) < MIN_KEY_BYTES:
        raise ValueError(f"hmac key must be at least {MIN_KEY_BYTES} bytes")
    return raw


class Redactor:
    """Turns arbitrary values into JSON and hides secrets.

    * keys containing one of ``keys`` (case-insensitive) get ``[REDACTED]``,
    * strings longer than ``max_str`` are cut,
    * objects that are not JSON become ``<TypeName>`` (their ``repr`` could leak data).
    """

    def __init__(self, keys: Iterable[str] = DEFAULT_REDACT_KEYS, max_str: int = 4096, max_depth: int = 20) -> None:
        self.keys = tuple(k.lower() for k in keys)
        if max_str < 16:
            raise ValueError("max_str must be at least 16")
        self.max_str = max_str
        self.max_depth = max_depth

    def secret_key(self, key: str) -> bool:
        lowered = key.lower()
        return any(k in lowered for k in self.keys)

    def __call__(self, value: object, depth: int = 0) -> Any:
        if value is None or isinstance(value, bool | int):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else str(value)
        if isinstance(value, str):
            if len(value) > self.max_str:
                return f"{value[: self.max_str]}...[{len(value) - self.max_str} more chars]"
            return value
        if depth >= self.max_depth:
            return "<too deep>"
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for k, v in value.items():
                key = k if isinstance(k, str) else str(k)
                out[key] = REDACTED if self.secret_key(key) else self(v, depth + 1)
            return out
        if isinstance(value, list | tuple | set | frozenset):
            return [self(v, depth + 1) for v in value]
        if isinstance(value, bytes | bytearray):
            return f"<{len(value)} bytes>"
        return f"<{type(value).__name__}>"
