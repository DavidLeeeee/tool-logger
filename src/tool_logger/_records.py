"""Record format: canonical JSON, the SHA-256 hash chain and HMAC signatures."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections.abc import Iterable, Mapping
from typing import Any

FORMAT_VERSION = 2
"""Format 2 adds a log id to every record, a ``log.start`` record first and ``log.end`` on rotation,
and a key id beside each signature. Format 1 files (tool-logger 0.x) still verify."""
GENESIS = "0" * 64
_SIG_DOMAIN = b"tool-logger/v1:"
MIN_KEY_BYTES = 16
START, END = "log.start", "log.end"
RESERVED_EVENTS = frozenset({START, END})
_EVENT_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_KID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

DEFAULT_REDACT_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "authorization",
    "bearer",
    "cookie",
    "privatekey",
    "credential",
    "sessionid",
    "jwt",
)
"""Matched against keys with case and everything but letters and digits removed: ``x-api-key``,
``API_KEY`` and ``apiKey`` all contain ``apikey``."""
REDACTED = "[REDACTED]"

# Secrets inside string values: the parts that are kept come first, the secret is replaced.
_SECRET_VALUES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b((?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]{8,}"),  # Authorization header values
    re.compile(  # name=value pairs in URLs, forms, command lines and JSON text
        r"(?i)([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
        r"signature|credential|session[_-]?id)[A-Za-z0-9_.-]*[\"']?\s*[=:]\s*[\"']?)[^&;\s\"',}]+"
    ),
    re.compile(  # command-line flags: --password hunter2
        r"(?i)((?:^|\s)--?[A-Za-z0-9_-]*(?:password|passwd|pwd|secret|token|api[_-]?key)[A-Za-z0-9_-]*\s+)(?!-)[^\s\"']+"
    ),
    re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+(?=@)"),  # user:password@ in URLs
    re.compile(r"\b(eyJ)[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+"),  # JWT
    re.compile(r"\b(AKIA|ASIA|ghp_|gho_|ghu_|ghs_|github_pat_|sk-|sk_live_|rk_live_|xox[abposr]-)[A-Za-z0-9_-]{10,}"),
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
)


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


def key_id(key: bytes) -> str:
    """The default key id: a short fingerprint of the key (it does not reveal the key)."""
    return "k:" + hashlib.sha256(b"tool-logger/kid:" + key).hexdigest()[:16]


def check_key_id(kid: object) -> str:
    if not isinstance(kid, str) or not _KID.fullmatch(kid):
        raise ValueError(f"key id must be 1-64 characters of A-Z a-z 0-9 _ . : -, got {kid!r}")
    return kid


def is_hex64(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def is_log_id(value: object) -> bool:
    return isinstance(value, str) and _HEX32.fullmatch(value) is not None


def check_event_name(event: object) -> str:
    if not isinstance(event, str) or not _EVENT_NAME.fullmatch(event):
        raise ValueError(f"event must be 1-64 characters of A-Z a-z 0-9 _ . : -, got {event!r}")
    if event in RESERVED_EVENTS:
        raise ValueError(f"event {event!r} is reserved for tool-logger")
    return event


def coerce_key(key: bytes | str) -> bytes:
    raw = key.encode() if isinstance(key, str) else key
    if not isinstance(raw, bytes):
        raise TypeError("hmac key must be bytes or str")
    if len(raw) < MIN_KEY_BYTES:
        raise ValueError(f"hmac key must be at least {MIN_KEY_BYTES} bytes")
    return raw


def _squash(key: str) -> str:
    return "".join(c for c in key.lower() if c.isalnum())


class Redactor:
    """Turns arbitrary values into JSON and hides secrets.

    * keys containing one of ``keys`` get ``[REDACTED]`` (compared without case, ``-``, ``_`` or
      spaces, so ``x-api-key`` matches ``apikey``),
    * secrets inside strings are replaced when ``scan_values`` is on (the default): ``Bearer ...``,
      ``password=...`` / ``access_token=...``, ``user:password@`` in URLs, JWTs, common API key
      formats and private key blocks,
    * strings longer than ``max_str`` are cut,
    * objects that are not JSON become ``<TypeName>`` (their ``repr`` could leak data).
    """

    def __init__(
        self,
        keys: Iterable[str] = DEFAULT_REDACT_KEYS,
        max_str: int = 4096,
        max_depth: int = 20,
        *,
        scan_values: bool = True,
    ) -> None:
        self.keys = tuple(k for k in (_squash(k) for k in keys) if k)
        if max_str < 16:
            raise ValueError("max_str must be at least 16")
        self.max_str = max_str
        self.max_depth = max_depth
        self.scan_values = scan_values

    def secret_key(self, key: str) -> bool:
        squashed = _squash(key)
        return any(k in squashed for k in self.keys)

    def secret_text(self, text: str) -> str:
        """*text* with secrets it contains replaced by ``[REDACTED]``."""
        for pattern in _SECRET_VALUES:
            text = pattern.sub(lambda m: m.group(1) + REDACTED, text)
        return text

    def __call__(self, value: object, depth: int = 0) -> Any:
        if value is None or isinstance(value, bool | int):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else str(value)
        if isinstance(value, str):
            if len(value) > self.max_str:
                value = f"{value[: self.max_str]}...[{len(value) - self.max_str} more chars]"
            return self.secret_text(value) if self.scan_values else value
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
