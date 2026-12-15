"""LoggerSink: writes every tooljigi decision and result to an AuditLog (no tooljigi import)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

from tool_logger.log import AuditLog

_SECTION_KEYS = frozenset(
    {
        "path",
        "hmac_key_env",
        "hmac_key_id",
        "redact_keys",
        "scan_values",
        "max_str",
        "durable",
        "include_result",
        "log_list",
    }
)


def _text(value: object) -> str | None:
    if value is None:
        return None
    value = getattr(value, "value", value)
    return value if isinstance(value, str) else str(value)


def _principal(principal: object) -> dict[str, Any] | None:
    if principal is None:
        return None
    return {
        "id": _text(getattr(principal, "id", None)),
        "roles": [str(r) for r in getattr(principal, "roles", ()) or ()],
        "via": [str(v) for v in getattr(principal, "via", ()) or ()],
    }


class LoggerSink:
    """A tooljigi sink. ``Jigi(sinks=[LoggerSink])`` reads the ``[logger]`` section of tooljigi.toml.

    Decision events record who asked for which tool, with which arguments,
    which gate decided and (tooljigi 0.3+) every gate's answer in order
    (``trail``); result events record success and duration. List-phase
    decisions (what the model was shown) are skipped unless ``log_list=True``.
    Tool results are written only with ``include_result=True``; only then does
    tooljigi 0.3+ hand them to this sink at all (``receives_results``).
    """

    name = "tool-logger"
    config_section = "logger"

    def __init__(
        self,
        log: AuditLog | str | os.PathLike[str],
        *,
        include_result: bool = False,
        log_list: bool = False,
        **log_options: Any,
    ) -> None:
        if isinstance(log, AuditLog):
            if log_options:
                raise TypeError("log options go to AuditLog(...) when you pass a log")
            self.log = log
        else:
            self.log = AuditLog(log, **log_options)
        self.include_result = include_result
        self.log_list = log_list

    @property
    def receives_results(self) -> bool:
        """Tells tooljigi 0.3+ whether to pass tool results to this sink (they may hold secrets)."""
        return self.include_result

    @classmethod
    def from_config(cls, section: Mapping[str, Any]) -> LoggerSink:
        unknown = sorted(set(section) - _SECTION_KEYS)
        if unknown:
            raise ValueError(f"[logger]: unknown key(s) {unknown}; known: {sorted(_SECTION_KEYS)}")
        path = section.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError('[logger]: path is required, e.g. path = "logs/tool-calls.jsonl"')
        options = {k: v for k, v in section.items() if k not in ("path", "include_result", "log_list")}
        if "redact_keys" in options:
            options["redact_keys"] = tuple(options["redact_keys"])
        return cls(
            path,
            include_result=bool(section.get("include_result", False)),
            log_list=bool(section.get("log_list", False)),
            **options,
        )

    def emit(self, event: object) -> None:
        kind = _text(getattr(event, "kind", None)) or "event"
        ctx = getattr(event, "ctx", None)
        decision = getattr(event, "decision", None)
        phase = _text(getattr(ctx, "phase", None))
        if kind == "decision" and phase == "list" and not self.log_list:
            return
        data: dict[str, Any] = {
            "phase": phase,
            "session": _text(getattr(ctx, "session", None)),
            "principal": _principal(getattr(ctx, "principal", None)),
            "verdict": _text(getattr(decision, "verdict", None)),
            "reason": _text(getattr(decision, "reason", None)),
            "gate": _text(getattr(decision, "gate", None)),
        }
        if kind == "decision":
            args = getattr(ctx, "args", None)
            data["args"] = dict(args) if isinstance(args, Mapping) else None
        trail = getattr(decision, "trail", None) or ()
        if trail:
            data["trail"] = [
                {
                    "gate": _text(getattr(entry, "gate", None)),
                    "verdict": _text(getattr(entry, "verdict", None)),
                    "reason": _text(getattr(entry, "reason", None)),
                }
                for entry in trail
            ]
        outcome = getattr(event, "outcome", None)
        if outcome is not None:
            data["ok"] = bool(getattr(outcome, "ok", False))
            data["error"] = _text(getattr(outcome, "error", None))
            data["duration_ms"] = getattr(outcome, "duration_ms", None)
            if self.include_result:
                data["result"] = getattr(outcome, "result", None)
        self.log.write(kind, _text(getattr(ctx, "tool", None)), data)

    __call__ = emit
