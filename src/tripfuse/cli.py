from __future__ import annotations

import argparse
import getpass
import json
import os
import queue
import signal
import sys
import tempfile
import threading
import time
from contextlib import contextmanager

from . import __version__
from .actuators import Unavailable, Webhook
from .audit import AuditLog, verify
from .config import Config, ConfigError, load
from .engine import Engine
from .events import EventError, parse
from .leases import OPEN, LeaseStore


def _key(name: str) -> bytes | None:
    return os.environ.get(name, "").encode() or None


def _notify(kind: str, detail: dict) -> None:
    print(json.dumps({"kind": kind, **detail}, ensure_ascii=False), flush=True)


def _actuator(cfg: Config):
    secret = _key("TRIPFUSE_WEBHOOK_SECRET")
    if cfg.webhook_url and secret:
        return Webhook(cfg.webhook_url, secret)
    if cfg.enforce:
        raise ConfigError("enforce = true needs TRIPFUSE_WEBHOOK_SECRET in the environment")
    return Unavailable()


@contextmanager
def _state(args, cfg):
    """Open the state directory for the single process allowed to act on it."""
    import fcntl

    os.makedirs(args.state, mode=0o700, exist_ok=True)
    with open(os.path.join(args.state, "lock"), "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigError("another tripfuse process is using this state directory") from None
        audit = AuditLog(os.path.join(args.state, "audit.jsonl"), time.time, _key("TRIPFUSE_AUDIT_KEY"))
        store = LeaseStore(os.path.join(args.state, "leases.db"), cfg, _actuator(cfg), audit, time.time)
        try:
            yield audit, store
        finally:
            store.close()
            audit.close()


def follow(path: str, stop: threading.Event, from_start: bool = False):
    """Yield complete lines as they are appended; survives rotation and truncation."""
    handle, buffer, first = None, b"", True
    while not stop.is_set():
        if handle is None:
            try:
                handle = open(path, "rb")
            except FileNotFoundError:
                first = False
                stop.wait(0.2)
                continue
            if first and not from_start:
                handle.seek(0, os.SEEK_END)
            first, buffer = False, b""
        chunk = handle.read(65536)
        if chunk:
            *lines, buffer = (buffer + chunk).split(b"\n")
            for line in lines:
                yield line.decode("utf-8", "replace")
            if len(buffer) > 1 << 20:
                buffer = b""
            continue
        try:
            now, mine = os.stat(path), os.fstat(handle.fileno())
            changed = now.st_ino != mine.st_ino or now.st_size < handle.tell()
        except FileNotFoundError:
            changed = False
        if changed:
            handle.close()
            handle = None
        else:
            stop.wait(0.05)
    if handle:
        handle.close()


def cmd_run(args) -> int:
    cfg = load(args.config)
    stop, lines = threading.Event(), queue.Queue(maxsize=10_000)
    done = object()

    def read():
        try:
            source = sys.stdin if args.input == "-" else follow(args.input, stop, args.from_start)
            for line in source:
                lines.put(line)
        finally:
            lines.put(done)

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    with _state(args, cfg) as (audit, store):
        audit.write("started", version=__version__, mode=store.mode)
        engine = Engine(cfg, store, audit, time.time, _notify)
        print(f"tripfuse {__version__} running, mode={store.mode}", file=sys.stderr, flush=True)
        threading.Thread(target=read, daemon=True).start()
        due = time.monotonic() + 1
        while not stop.is_set():
            try:
                line = lines.get(timeout=max(0.0, min(1.0, due - time.monotonic())))
                if line is done:
                    break
                engine.feed(line)
            except queue.Empty:
                pass
            if time.monotonic() >= due:
                store.reconcile()
                due = time.monotonic() + 1
        waiting = len(store.rows(f"mode='enforce' AND state IN {OPEN}"))
        audit.write("stopped", stats=dict(engine.stats), open_enforced_leases=waiting)
        if waiting:
            print(f"warning: {waiting} enforced lease(s) still open; "
                  "run tripfuse again or `tripfuse reconcile` to revert them", file=sys.stderr)
    return 0


def cmd_replay(args) -> int:
    """What would have happened? Always dry-run, on the log's own clock."""
    from dataclasses import replace

    cfg = replace(load(args.config), enforce=False)
    events = []
    with open(args.file, encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip():
                try:
                    events.append(parse(line))
                except EventError as exc:
                    print(f"line {number}: {exc}", file=sys.stderr)
    if not events:
        print("no usable events", file=sys.stderr)
        return 1
    now = [events[0].time]
    clock = lambda: now[0]
    with tempfile.TemporaryDirectory() as tmp:
        audit = AuditLog(os.path.join(tmp, "audit.jsonl"), clock)
        store = LeaseStore(":memory:", cfg, Unavailable(), audit, clock)
        engine = Engine(cfg, store, audit, clock, _notify)
        for event in events:
            now[0] = max(now[0], event.time)
            store.reconcile()
            engine.handle(event)
        store.close()
        audit.close()
    print(json.dumps({"kind": "summary", **engine.stats}))
    return 0


def cmd_leases(args) -> int:
    path = os.path.join(args.state, "leases.db")
    if not os.path.exists(path):
        print("no leases yet")
        return 0
    store = LeaseStore(path, load(args.config), Unavailable(), None, time.time)
    try:
        for row in store.rows("1" if args.all else f"state IN {OPEN}"):
            left = int(row["expires_at"] - time.time())
            print(f"{row['id'][:12]}  {row['mode']:<8} {row['state']:<10} {row['action']:<22} "
                  f"{row['subject']}  expires_in={left}s  {row['reason']}"
                  + (f"  error={row['last_error']}" if row["last_error"] else ""))
    finally:
        store.close()
    return 0


def cmd_release(args) -> int:
    """Works while the engine runs: it marks leases, and the engine reverts them."""
    path = os.path.join(args.state, "leases.db")
    if not os.path.exists(path):
        print("no leases yet")
        return 1
    if not args.all and (not args.id or len(args.id) < 6 or not args.id.isalnum()):
        print("give at least 6 characters of a lease id, or --all", file=sys.stderr)
        return 2
    store = LeaseStore(path, load(args.config), Unavailable(), None, time.time)
    try:
        where, params = ("1", ()) if args.all else ("substr(id,1,?)=?", (len(args.id), args.id))
        found = store.release(where, params, getpass.getuser())
    finally:
        store.close()
    print(f"{len(found)} lease(s) marked for release; the running engine reverts them within about a "
          "second. If it is not running, use `tripfuse reconcile`.")
    return 0 if found else 1


def cmd_reconcile(args) -> int:
    with _state(args, load(args.config)) as (_, store):
        store.recover()
        store.reconcile()
        left = len(store.rows("state='REVERTING'"))
    print(f"{left} revert(s) still failing" if left else "reconciled")
    return 1 if left else 0


def cmd_verify(args) -> int:
    result = verify(args.file, _key("TRIPFUSE_AUDIT_KEY"), args.expect_head)
    if result.ok:
        print(f"ok: {result.records} records, head {result.head}")
        return 0
    print(f"BROKEN at line {result.line}: {result.problem}")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tripfuse", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(required=True)

    def command(name, func, help_text, state=True):
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(func=func)
        p.add_argument("--config", help="TOML file; without one, defaults apply (dry-run)")
        if state:
            p.add_argument("--state", default="./tripfuse-state", help="state directory")
        return p

    p = command("run", cmd_run, "follow an event log")
    p.add_argument("--input", required=True, help="JSONL file to follow, or - for stdin")
    p.add_argument("--from-start", action="store_true", help="read existing lines too")
    p = command("replay", cmd_replay, "dry-run a recorded log", state=False)
    p.add_argument("file")
    p = command("leases", cmd_leases, "list open leases")
    p.add_argument("--all", action="store_true", help="include reverted leases")
    p = command("release", cmd_release, "end leases early")
    p.add_argument("id", nargs="?")
    p.add_argument("--all", action="store_true")
    command("reconcile", cmd_reconcile, "revert what is due, once, without the engine")
    p = command("verify", cmd_verify, "check the audit log", state=False)
    p.add_argument("file")
    p.add_argument("--expect-head", help="head hash you stored elsewhere")

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ConfigError, ValueError, OSError) as exc:
        print(f"tripfuse: {exc}", file=sys.stderr)
        return 2
