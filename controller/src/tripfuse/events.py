"""Normalised event model and parser."""
from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone

# MITRE ATT&CK enterprise tactics, in the order used to measure progression.
TACTICS = (
    "reconnaissance", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
)
STAGE = {name: i for i, name in enumerate(TACTICS)}
MAX_FIELD = 256


class EventError(ValueError):
    """The input line is not a usable event."""


@dataclass(frozen=True)
class Event:
    time: float
    actor: str
    host: str
    action: str
    tactic: str | None = None
    target: str = ""
    canary: bool = False


def _time(value) -> float:
    if isinstance(value, bool):
        raise EventError("event_time must be ISO 8601 or epoch seconds")
    if isinstance(value, (int, float)):
        result = float(value)
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise EventError("event_time is not valid ISO 8601") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        result = parsed.timestamp()
    else:
        raise EventError("event_time is required")
    if not math.isfinite(result):
        raise EventError("event_time must be finite")
    return result


def _text(raw: dict, key: str, required: bool = True) -> str:
    value = raw.get(key)
    if value is None or value == "":
        if required:
            raise EventError(f"{key} is required")
        return ""
    if not isinstance(value, str) or len(value) > MAX_FIELD:
        raise EventError(f"{key} must be a string of at most {MAX_FIELD} characters")
    # Identities are case-folded so "Alice" and "alice" cannot split a score.
    value = value.strip().casefold()
    if required and not value:
        raise EventError(f"{key} is required")
    if not value.isprintable():
        raise EventError(f"{key} contains control characters")
    return value


def parse(line: str) -> Event:
    try:
        raw = json.loads(line)
    except (ValueError, RecursionError) as exc:
        raise EventError("not valid JSON") from exc
    if not isinstance(raw, dict):
        raise EventError("event must be a JSON object")
    canary = raw.get("canary", False)
    if not isinstance(canary, bool):
        raise EventError("canary must be true or false")
    tactic = _text(raw, "tactic", False).replace("_", "-").replace(" ", "-") or None
    if tactic is not None and tactic not in STAGE:
        raise EventError(f"unknown tactic {tactic!r}")
    return Event(
        time=_time(raw.get("event_time")), actor=_text(raw, "actor"),
        host=_text(raw, "host"), action=_text(raw, "action"),
        tactic=tactic, target=_text(raw, "target", False), canary=canary,
    )
