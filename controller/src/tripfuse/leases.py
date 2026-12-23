"""Durable containment leases.

    PENDING -> ACTIVE -> REVERTING -> REVERTED

A row is committed as PENDING *before* the actuator is called. Whatever happens
next (crash, timeout, error), the row says "this may be in force", and anything
that may be in force is eventually reverted.
"""
from __future__ import annotations

import sqlite3
import uuid

from .config import Config

SCHEMA = """
CREATE TABLE IF NOT EXISTS leases (
    id TEXT PRIMARY KEY, subject TEXT NOT NULL, action TEXT NOT NULL, step INTEGER NOT NULL,
    pool TEXT NOT NULL, mode TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL,
    created_at REAL NOT NULL, expires_at REAL NOT NULL, hard_expires_at REAL NOT NULL,
    last_evidence REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    retry_at REAL NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS leases_open ON leases(state, subject);
CREATE INDEX IF NOT EXISTS leases_budget ON leases(mode, pool, created_at);
CREATE TABLE IF NOT EXISTS holds (subject TEXT PRIMARY KEY, until REAL NOT NULL);
"""
OPEN = "('PENDING','ACTIVE','REVERTING')"


class LeaseStore:
    def __init__(self, path: str, cfg: Config, actuator, audit, clock):
        self.cfg, self.actuator, self.audit, self.clock = cfg, actuator, audit, clock
        self.mode = "enforce" if cfg.enforce else "dry_run"
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # -- queries ---------------------------------------------------------
    def rows(self, where: str = "1", args: tuple = ()) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            f"SELECT * FROM leases WHERE {where} ORDER BY created_at, step", args)]

    def active(self, subject: str) -> list[dict]:
        return self.rows("subject=? AND mode=? AND state='ACTIVE'", (subject, self.mode))

    def held_by_human(self, subject: str) -> bool:
        row = self.db.execute("SELECT until FROM holds WHERE subject=?", (subject,)).fetchone()
        return bool(row and row["until"] > self.clock())

    def budget_left(self, subject: str, pool: str) -> bool:
        """Budgets count subjects and live in the database, so a restart does not refill them."""
        budget = self.cfg.budget(pool)
        base = f"SELECT COUNT(DISTINCT subject) FROM leases WHERE mode=? AND pool=? AND subject<>?"
        args = (self.mode, pool, subject)
        held = self.db.execute(f"{base} AND state IN {OPEN}", args).fetchone()[0]
        recent = self.db.execute(f"{base} AND created_at>?",
                                 (*args, self.clock() - self.cfg.budget_period)).fetchone()[0]
        return held < budget.active and recent < budget.per_period

    # -- changes ---------------------------------------------------------
    def _set(self, lease: dict, **values) -> None:
        names = ", ".join(f"{k}=?" for k in values)
        self.db.execute(f"UPDATE leases SET {names} WHERE id=?", (*values.values(), lease["id"]))
        lease.update(values)

    def _log(self, kind: str, lease: dict, **extra) -> None:
        self.audit.write(kind, lease=lease["id"], subject=lease["subject"],
                         action=lease["action"], mode=lease["mode"], **extra)

    def _log_quietly(self, kind: str, lease: dict, **extra) -> None:
        """For undo paths: a full disk must not keep someone locked out."""
        try:
            self._log(kind, lease, **extra)
        except OSError:
            pass

    def grant(self, subject: str, step: int, action: str, pool: str, reason: str, when: float) -> dict:
        now = self.clock()
        # If an earlier revert of the same action is still being retried, take that
        # lease over. Two leases for one action could undo each other.
        stuck = self.rows("subject=? AND action=? AND mode=? AND state='REVERTING'",
                          (subject, action, self.mode))
        lease = stuck[0] if stuck else {"id": uuid.uuid4().hex, "subject": subject, "action": action,
                                        "mode": self.mode}
        values = dict(step=step, pool=pool, state="PENDING", reason=reason, created_at=now,
                      expires_at=now + self.cfg.lease.ttl, hard_expires_at=now + self.cfg.lease.max_ttl,
                      last_evidence=min(when, now), attempts=0, retry_at=0.0, last_error="")
        # Logged first: if it cannot be recorded, it does not happen.
        self._log("contain", lease, step=step, pool=pool, reason=reason,
                  expires_at=values["expires_at"])
        if stuck:
            self._set(lease, **values)
        else:
            lease.update(values)
            self.db.execute(f"INSERT INTO leases ({','.join(lease)}) VALUES ({','.join('?' * len(lease))})",
                            tuple(lease.values()))
        if lease["mode"] == "enforce":
            try:
                self.actuator.apply(lease)
            except Exception as exc:  # a timeout may still have taken effect: undo it
                self._set(lease, state="REVERTING", last_error=repr(exc)[:300])
                self._log_quietly("apply_failed", lease, error=lease["last_error"])
                return lease
        # Conditional: a person may have released it while the actuator was working.
        self.db.execute("UPDATE leases SET state='ACTIVE' WHERE id=? AND state='PENDING'", (lease["id"],))
        return self.rows("id=?", (lease["id"],))[0]

    def touch(self, subject: str, when: float) -> None:
        """Fresh means when it happened, not when a slow log pipeline delivered it."""
        self.db.execute("UPDATE leases SET last_evidence=MAX(last_evidence, ?) "
                        "WHERE subject=? AND mode=? AND state='ACTIVE'",
                        (min(when, self.clock()), subject, self.mode))

    def release(self, where: str, args: tuple, by: str) -> list[dict]:
        """A person ends leases early; the subject is then left alone for a while."""
        found = []
        for lease in self.rows(f"state IN {OPEN} AND ({where})", args):
            # The running engine may have reverted it since: do not open it again.
            done = self.db.execute("UPDATE leases SET state='REVERTING', retry_at=0, last_error=? "
                                   f"WHERE id=? AND state IN {OPEN}", (f"released by {by}", lease["id"]))
            if done.rowcount:
                found += self.rows("id=?", (lease["id"],))
            self.db.execute("INSERT OR REPLACE INTO holds VALUES (?,?)",
                            (lease["subject"], self.clock() + self.cfg.lease.release_hold))
        return found

    def recover(self) -> None:
        """Call once at startup, before any event is processed."""
        for lease in self.rows("state='PENDING'"):
            self._set(lease, state="REVERTING", last_error="interrupted while applying")
            self._log_quietly("recovered", lease)

    def reconcile(self) -> None:
        now = self.clock()
        for lease in self.rows("state='ACTIVE' AND expires_at<=?", (now,)):
            fresh = now - lease["last_evidence"] < self.cfg.lease.quiet
            if fresh and now < lease["hard_expires_at"] and lease["mode"] == self.mode:
                until = min(now + self.cfg.lease.ttl, lease["hard_expires_at"])
                extended = {**lease, "expires_at": until}
                try:
                    if lease["mode"] == "enforce":
                        self.actuator.apply(extended)  # tells the receiver the new expiry
                    self._set(lease, expires_at=until)
                    self._log_quietly("extended", lease, expires_at=until)
                    continue
                except Exception as exc:
                    self._set(lease, last_error=repr(exc)[:300])
            if fresh:
                self._log_quietly("needs_human", lease,
                                  why="lease ended while suspicious activity continues")
            self._set(lease, state="REVERTING", retry_at=0.0)
        for lease in self.rows("state='REVERTING' AND retry_at<=?", (now,)):
            self._revert(lease)

    def _revert(self, lease: dict) -> None:
        # Real leases are reverted even if the engine now runs in dry-run mode.
        if lease["mode"] == "enforce":
            try:
                self.actuator.revert(lease)
            except Exception as exc:
                attempts = lease["attempts"] + 1
                self._set(lease, attempts=attempts, last_error=repr(exc)[:300],
                          retry_at=self.clock() + min(300, 2 ** min(attempts, 9)))
                self._log_quietly("rollback_failed", lease, attempts=attempts, error=lease["last_error"])
                return
        self._set(lease, state="REVERTED")
        self._log_quietly("reverted", lease, note=lease["last_error"])
