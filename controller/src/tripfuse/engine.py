"""Turns events into alerts and bounded containment."""
from __future__ import annotations

from collections import Counter

from .config import Config
from .events import Event, EventError, parse
from .leases import LeaseStore
from .scorer import Score, Scorer

REPEAT = 60  # seconds before the same finding about the same subject is logged again


class Engine:
    def __init__(self, cfg: Config, leases: LeaseStore, audit, clock, notify=lambda kind, detail: None):
        self.cfg, self.leases, self.audit, self.clock, self.notify = cfg, leases, audit, clock, notify
        self.scorer = Scorer(cfg.scoring, cfg.max_event_age + cfg.max_clock_skew)
        self.stats: Counter = Counter()
        self._logged: dict[tuple[str, str], tuple[float, int]] = {}
        leases.recover()
        leases.reconcile()

    def feed(self, line: str) -> None:
        if not line.strip():
            return
        try:
            event = parse(line)
        except EventError as exc:
            self.stats["rejected"] += 1
            self._report("rejected_event", "input", 0, error=str(exc))
            return
        self.handle(event)

    def handle(self, ev: Event) -> None:
        self.stats["events"] += 1
        now = self.clock()
        # A forged future timestamp could push real evidence out of the window;
        # a replayed old log could contain someone for last week's incident.
        if ev.time > now + self.cfg.max_clock_skew or ev.time < now - self.cfg.max_event_age:
            self.stats["out_of_time"] += 1
            self._report("event_out_of_time", f"actor:{ev.actor}", 0, event_time=ev.time, canary=ev.canary)
            return
        for score in self.scorer.add(ev):
            if score.total >= self.cfg.scoring.contain_at:
                self._contain(score, ev)
            elif score.total >= self.cfg.scoring.alert_at:
                self._finding("alert", score)

    def _contain(self, score: Score, ev: Event) -> None:
        subject = score.subject
        if self.cfg.allowlisted(subject):
            return self._finding("not_contained_allowlisted", score)
        if self.leases.held_by_human(subject):
            return self._finding("not_contained_human_release", score)

        step, pool, held = 0, score.pool, self.leases.active(subject)
        if held:
            if not (ev.canary or ev.tactic):
                return  # ordinary activity neither prolongs nor escalates a lease
            self.leases.touch(subject, ev.time)
            latest = max(held, key=lambda lease: lease["step"])
            step, pool = latest["step"] + 1, latest["pool"]  # one subject uses one budget
            settled = latest["created_at"] + self.cfg.lease.escalate_after
            if step >= len(self.cfg.steps(score.kind)) or min(ev.time, self.clock()) <= settled:
                return
        elif not self.leases.budget_left(subject, score.pool):
            return self._finding("not_contained_budget_exhausted", score)

        action = self.cfg.steps(score.kind)[step]
        try:
            lease = self.leases.grant(subject, step, action, pool, "; ".join(score.reasons),
                                      ev.time)
        except OSError as exc:
            self.stats["audit_unavailable"] += 1
            self.notify("not_contained_audit_unavailable", {"subject": subject, "error": str(exc)})
            return
        kind = ("contained" if lease["state"] == "ACTIVE" else
                "released_while_applying" if self.leases.held_by_human(subject) else "contain_failed")
        self.stats[kind] += 1
        self.notify(kind, {"subject": subject, "action": action, "mode": lease["mode"],
                           "score": score.total, "reasons": list(score.reasons), "lease": lease["id"]})

    def _finding(self, kind: str, score: Score) -> None:
        self.stats[kind] += 1
        self._report(kind, score.subject, score.total, reasons=list(score.reasons))

    def _report(self, kind: str, subject: str, total: int, **detail) -> None:
        """Log once per subject and minute, or sooner if the score went up."""
        now = self.clock()
        when, before = self._logged.get((kind, subject), (float("-inf"), -1))
        if now - when < REPEAT and total <= before:
            return
        if len(self._logged) > 10_000:
            self._logged = {k: v for k, v in self._logged.items() if now - v[0] < REPEAT}
        self._logged[(kind, subject)] = (now, total)
        try:
            self.audit.write(kind, subject=subject, score=total, **detail)
        except OSError:
            self.stats["audit_unavailable"] += 1
        self.notify(kind, {"subject": subject, "score": total, **detail})
