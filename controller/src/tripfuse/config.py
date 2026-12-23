"""Configuration. Unknown keys are errors: a typo must not weaken a guardrail."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from fnmatch import fnmatchcase


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Scoring:
    window: float = 120
    burst: float = 10
    burst_actions: int = 4
    canary_actor: int = 70
    canary_host: int = 40
    alert_at: int = 40
    contain_at: int = 70


@dataclass(frozen=True)
class Lease:
    ttl: float = 900             # first expiry
    quiet: float = 300           # extend instead of reverting if evidence is this fresh
    max_ttl: float = 7200        # hard ceiling, however fresh the evidence
    escalate_after: float = 5    # seconds a step gets to work before the next one
    release_hold: float = 3600   # after a human release, do not contain again


@dataclass(frozen=True)
class Budget:
    """At most this many subjects held at once / newly held per period."""
    active: int
    per_period: int


@dataclass(frozen=True)
class Config:
    enforce: bool = False
    max_event_age: float = 900
    max_clock_skew: float = 60
    budget_period: float = 3600
    allowlist: tuple[str, ...] = ()
    webhook_url: str = ""
    scoring: Scoring = field(default_factory=Scoring)
    lease: Lease = field(default_factory=Lease)
    canary_budget: Budget = Budget(10, 20)
    behavior_budget: Budget = Budget(3, 5)
    # Least intrusive first. The names are a contract with your webhook receiver.
    actor_steps: tuple[str, ...] = ("require_step_up_auth", "suspend_actor")
    host_steps: tuple[str, ...] = ("restrict_egress", "isolate_host")

    def allowlisted(self, subject: str) -> bool:
        return any(fnmatchcase(subject, pattern) for pattern in self.allowlist)

    def budget(self, pool: str) -> Budget:
        return self.canary_budget if pool == "canary" else self.behavior_budget

    def steps(self, kind: str) -> tuple[str, ...]:
        return self.actor_steps if kind == "actor" else self.host_steps


def _build(cls, raw, where: str):
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table")
    known = {f.name: f.type for f in fields(cls)}
    for key, value in raw.items():
        if key not in known:
            raise ConfigError(f"unknown setting {where}.{key}")
        kinds = {"int": int, "float": (int, float)}[known[key]]
        if isinstance(value, bool) or not isinstance(value, kinds) or not 0 <= value < 1e9:
            raise ConfigError(f"{where}.{key} must be a non-negative number")
    try:
        return cls(**raw)
    except TypeError as exc:
        raise ConfigError(f"{where} is incomplete") from exc


def from_dict(raw: dict) -> Config:
    known = {f.name for f in fields(Config)}
    out = dict(raw)
    for key in raw:
        if key not in known:
            raise ConfigError(f"unknown setting {key}")
    for key, cls in (("scoring", Scoring), ("lease", Lease),
                     ("canary_budget", Budget), ("behavior_budget", Budget)):
        if key in out:
            out[key] = _build(cls, out[key], key)
    for key in ("allowlist", "actor_steps", "host_steps"):
        if key in out:
            if not isinstance(out[key], list) or not all(isinstance(v, str) and v for v in out[key]):
                raise ConfigError(f"{key} must be a list of strings")
            out[key] = tuple(out[key])
    if not isinstance(out.get("enforce", False), bool):
        raise ConfigError("enforce must be true or false")
    if not isinstance(out.get("webhook_url", ""), str):
        raise ConfigError("webhook_url must be a string")
    for key in ("max_event_age", "max_clock_skew", "budget_period"):
        if key in out and (isinstance(out[key], bool) or not isinstance(out[key], (int, float)) or not 0 <= out[key] < 1e9):
            raise ConfigError(f"{key} must be a non-negative number")
    out["allowlist"] = tuple(p.casefold() for p in out.get("allowlist", ()))
    for pattern in out["allowlist"]:
        if not pattern.startswith(("actor:", "host:")):
            raise ConfigError(f"allowlist entry {pattern!r} must start with actor: or host:")
    cfg = Config(**out)
    if not 0 < cfg.scoring.alert_at <= cfg.scoring.contain_at <= 100:
        raise ConfigError("need 0 < scoring.alert_at <= scoring.contain_at <= 100")
    if cfg.scoring.contain_at <= 50:
        raise ConfigError("scoring.contain_at must exceed 50, so one behavioural signal cannot contain alone")
    if cfg.scoring.window < 1 or cfg.scoring.burst_actions < 2:
        raise ConfigError("scoring.window must be at least 1 second and burst_actions at least 2")
    if not 0 < cfg.lease.ttl <= cfg.lease.max_ttl:
        raise ConfigError("need 0 < lease.ttl <= lease.max_ttl")
    if not cfg.actor_steps or not cfg.host_steps:
        raise ConfigError("actor_steps and host_steps need at least one step")
    if cfg.enforce and not cfg.webhook_url:
        raise ConfigError("enforce = true needs webhook_url")
    return cfg


def load(path: str | None) -> Config:
    if path is None:
        return Config()
    with open(path, "rb") as handle:
        try:
            return from_dict(tomllib.load(handle))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{path}: {exc}") from exc
