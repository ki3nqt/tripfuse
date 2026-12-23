"""Sliding-window scoring on two axes: who acted, and where."""
from __future__ import annotations

from bisect import bisect_left, bisect_right, insort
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
    def __init__(self, cfg: Scoring, max_delay: float = 960):
        self.cfg = cfg
        # Evidence is kept for as long as a late event may still need it.
        self.horizon = cfg.window + max_delay
        # subject -> (signatures seen, rows sorted by time). Repeats within a second
        # collapse, which bounds memory without letting a flood evict evidence.
        self._seen: dict[tuple[str, str], tuple[set, list[tuple]]] = {}
        self._since_prune = 0

    def add(self, ev: Event) -> list[Score]:
        self._since_prune += 1
        if self._since_prune >= 5000:
            self._since_prune = 0
            floor = ev.time - self.horizon
            self._seen = {k: v for k, v in self._seen.items() if v[1][-1][0] >= floor}
        return [self._axis("actor", ev.actor, ev), self._axis("host", ev.host, ev)]

    def _axis(self, kind: str, name: str, ev: Event) -> Score:
        window = self.cfg.window
        signatures, rows = self._seen.setdefault((kind, name), (set(), []))
        row = (ev.time, STAGE.get(ev.tactic, -1), ev.action, ev.canary, ev.target if ev.canary else "")
        signature = (int(ev.time), *row[1:])
        if signature not in signatures:
            signatures.add(signature)
            insort(rows, row)
        stale = bisect_left(rows, (rows[-1][0] - self.horizon,))
        if stale > 256:  # in batches, so the cost per event stays small
            for old in rows[:stale]:
                signatures.discard((int(old[0]), *old[1:]))
            del rows[:stale]
        near = rows[bisect_left(rows, (ev.time - window,)):bisect_right(rows, (ev.time + window, 99))]
        # `near` spans every window that contains this event, and more evidence never
        # lowers a score, so this is an upper bound. Usually it settles the matter.
        best = self._score(kind, name, near)
        if near[-1][0] <= ev.time or best.total < self.cfg.alert_at:
            return best
        # A late event can complete a sequence whose end was already seen. Try the
        # windows that contain it until one reaches the bound. A window that can grow
        # to the right without losing anything on the left is covered by the larger one.
        bound, best = self._rank(best), None
        later = sorted({ev.time} | {r[0] for r in near if r[0] > ev.time})
        starts = [bisect_left(near, (end - window,)) for end in later]
        ends = [end for i, end in enumerate(later) if i + 1 == len(later) or starts[i + 1] > starts[i]]
        for end in ends:
            first = bisect_left(near, (end - window,))
            last = bisect_right(near, (end, 99))
            score = self._score(kind, name, near[first:last])
            if best is None or self._rank(score) > self._rank(best):
                best = score
                if self._rank(best) == bound:
                    break
        return best

    def _rank(self, score: Score) -> tuple:
        """Containment backed by a decoy wins, so that it draws on the decoy budget."""
        return (score.canary > 0 and score.total >= self.cfg.contain_at, score.total, score.canary)

    def _score(self, kind: str, name: str, rows: list[tuple]) -> Score:
        cfg, reasons = self.cfg, []

        decoys = sorted({r[4] or r[2] for r in rows if r[3]})
        canary = 0
        if decoys:
            canary = cfg.canary_actor if kind == "actor" else cfg.canary_host
            reasons.append("touched decoy: " + ", ".join(decoys[:3]))

        # Tempo counts *different* actions, so a fast but repetitive job is quiet.
        distinct, counts, left = 0, {}, 0
        for right in rows:
            counts[right[2]] = counts.get(right[2], 0) + 1
            while right[0] - rows[left][0] > cfg.burst:
                old = rows[left][2]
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
            stage = row[1]
            if stage >= 0:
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
