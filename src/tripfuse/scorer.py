"""Sliding-window scoring on two axes: who acted, and where."""
from __future__ import annotations

from dataclasses import dataclass

from .config import Scoring
from .events import STAGE, Event


@dataclass(frozen=True)
class Score:
    kind: str           # "actor" or "host"
    name: str
    total: int
    canary: int
    tempo: int
    stages: int
    reasons: tuple[str, ...]

    @property
    def subject(self) -> str:
        return f"{self.kind}:{self.name}"

    @property
    def pool(self) -> str:
        """Budget pool. Canary evidence never competes with behavioural noise."""
        return "canary" if self.canary else "behavior"


class Scorer:
    def __init__(self, cfg: Scoring):
        self.cfg = cfg
        # subject -> {(second, action, tactic, canary, target): first time seen}
        # Collapsing repeats per second bounds memory without letting a flood of
        # identical events evict earlier evidence.
        self._seen: dict[tuple[str, str], dict[tuple, float]] = {}
        self._since_prune = 0

    def add(self, ev: Event) -> list[Score]:
        self._since_prune += 1
        if self._since_prune >= 5000:
            self._prune(ev.time)
        return [self._axis("actor", ev.actor, ev), self._axis("host", ev.host, ev)]

    def _prune(self, now: float) -> None:
        self._since_prune = 0
        floor = now - 2 * self.cfg.window
        for key in [k for k, v in self._seen.items() if max(v.values()) < floor]:
            del self._seen[key]

    def _axis(self, kind: str, name: str, ev: Event) -> Score:
        seen = self._seen.setdefault((kind, name), {})
        signature = (int(ev.time), ev.action, ev.tactic, ev.canary, ev.target if ev.canary else "")
        seen[signature] = min(ev.time, seen.get(signature, ev.time))
        newest = max(seen.values())
        floor = newest - 2 * self.cfg.window
        if len(seen) > 64:
            for old in [k for k, t in seen.items() if t < floor]:
                del seen[old]
        rows = sorted(((t, k[1], k[2], k[3], k[4]) for k, t in seen.items()),
                      key=lambda r: (r[0], STAGE.get(r[2], -1)))
        # A late event can complete a sequence whose end was already seen, so
        # score every window that contains it and keep the strongest.
        ends = {ev.time} | {r[0] for r in rows if ev.time < r[0] <= ev.time + self.cfg.window}
        best = None
        for end in ends:
            window = [r for r in rows if end - self.cfg.window <= r[0] <= end]
            score = self._score(kind, name, window)
            if best is None or score.total > best.total:
                best = score
        return best

    def _score(self, kind: str, name: str, rows: list[tuple]) -> Score:
        cfg, reasons = self.cfg, []

        decoys = sorted({r[4] or r[1] for r in rows if r[3]})
        canary = 0
        if decoys:
            canary = cfg.canary_actor if kind == "actor" else cfg.canary_host
            reasons.append("touched decoy: " + ", ".join(decoys[:3]))

        # Tempo counts *different* actions, so a fast but repetitive job is quiet.
        distinct, counts, left = 0, {}, 0
        for right in rows:
            counts[right[1]] = counts.get(right[1], 0) + 1
            while right[0] - rows[left][0] > cfg.burst:
                old = rows[left][1]
                counts[old] -= 1
                if not counts[old]:
                    del counts[old]
                left += 1
            distinct = max(distinct, len(counts))
        tempo = 40 if distinct >= cfg.burst_actions else 20 if distinct == cfg.burst_actions - 1 else 0
        if tempo:
            reasons.append(f"{distinct} different actions within {cfg.burst:g}s")

        # Longest run of tactics that moves forward in time and in kill chain.
        chain: dict[int, int] = {}
        for row in rows:
            if row[2] is not None:
                stage = STAGE[row[2]]
                length = 1 + max((n for s, n in chain.items() if s < stage), default=0)
                chain[stage] = max(length, chain.get(stage, 0))
        depth = max(chain.values(), default=0)
        stages = min(50, 10 * depth) if depth >= 3 else 0
        if stages:
            reasons.append(f"advanced through {depth} ATT&CK tactics within {cfg.window:g}s")

        total = min(100, canary + tempo + stages)
        if kind == "host" and not canary:
            # Busy shared hosts mix many people's activity; behaviour alone may
            # alert on a host but must never contain it.
            total = min(total, cfg.contain_at - 1)
        return Score(kind, name, total, canary, tempo, stages, tuple(reasons))
