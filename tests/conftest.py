from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

KEY = "k" * 32


@dataclass
class Principal:
    id: str | None = "u1"
    roles: tuple[str, ...] = ("viewer",)
    via: tuple[str, ...] = ()


@dataclass
class Ctx:
    tool: str = "get_user"
    args: Any = field(default_factory=lambda: {"user_id": "1", "api_token": "t0p"})
    principal: Any = field(default_factory=Principal)
    phase: str = "call"
    session: str | None = "s1"


@dataclass
class Decision:
    verdict: Any = "allow"
    reason: str = "allowed (viewer.allow: get_user)"
    gate: str = "rbac"


@dataclass
class Outcome:
    ok: bool = True
    duration_ms: float = 1.5
    error: str | None = None
    result: Any = "user 1"


@dataclass
class Event:
    kind: str = "decision"
    ctx: Any = field(default_factory=Ctx)
    decision: Any = field(default_factory=Decision)
    outcome: Any = None
