"""Append-only, hash-chained audit log."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass

GENESIS = "0" * 64


def _digest(body: dict, key: bytes | None) -> str:
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()


def _check(line: bytes, key: bytes | None) -> dict | None:
    """The record if its own hash holds, else None."""
    try:
        record = json.loads(line)
        claimed = record.pop("hash")
        if hmac.compare_digest(claimed, _digest(record, key)) and isinstance(record["seq"], int):
            return {**record, "hash": claimed}
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


class AuditLog:
    """With a key the chain is an HMAC, so rewriting it needs the key as well."""

    def __init__(self, path: str, clock, key: bytes | None = None):
        self.path, self.clock, self.key = path, clock, key
        self.seq, self.head = 0, GENESIS
        damaged = None
        if os.path.exists(path) and os.path.getsize(path):
            last = self._last_line()
            record = _check(last, key) if last.endswith(b"\n") else None
            if record:
                self.seq, self.head = record["seq"], record["hash"]
            else:
                # A torn final write must not stop the engine from starting,
                # because starting is what reverts outstanding leases.
                damaged = f"{path}.damaged-{int(clock())}"
                n = 0
                while os.path.exists(damaged):
                    n += 1
                    damaged = f"{path}.damaged-{int(clock())}-{n}"
                os.replace(path, damaged)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._file = os.fdopen(fd, "ab")
        if damaged:
            self.write("chain_reset", previous_file=os.path.basename(damaged))

    def _last_line(self) -> bytes:
        with open(self.path, "rb") as handle:
            size, step = os.path.getsize(self.path), 4096
            while True:
                handle.seek(max(0, size - step))
                data = handle.read()
                cut = data.rfind(b"\n", 0, -1)  # a blank last line counts as damage
                if cut >= 0:
                    return data[cut + 1:]
                if step >= size:
                    return data
                step *= 2

    def write(self, kind: str, **detail) -> None:
        body = {"seq": self.seq + 1, "time": round(self.clock(), 3), "kind": kind,
                "detail": detail, "prev": self.head}
        digest = _digest(body, self.key)
        line = json.dumps({**body, "hash": digest}, ensure_ascii=False) + "\n"
        start = self._file.tell()
        try:
            self._file.write(line.encode())
            self._file.flush()
            os.fsync(self._file.fileno())
        except OSError:
            try:
                os.ftruncate(self._file.fileno(), start)
            except OSError:
                pass
            raise
        self.seq, self.head = body["seq"], digest

    def close(self) -> None:
        self._file.close()


@dataclass(frozen=True)
class Verdict:
    ok: bool
    records: int
    head: str
    line: int = 0
    problem: str = ""


def verify(path: str, key: bytes | None = None, expect_head: str | None = None) -> Verdict:
    """Find the first line that breaks the chain.

    Removing records from the end leaves a valid shorter chain; only comparing
    with a head hash stored elsewhere (expect_head) reveals that.
    """
    count, head = 0, GENESIS
    with open(path, "rb") as handle:
        for number, line in enumerate(handle, 1):
            record = _check(line, key)
            if record is None:
                return Verdict(False, count, head, number, "record was altered, or the key is wrong")
            if record["prev"] != head or record["seq"] != count + 1:
                return Verdict(False, count, head, number, "a record before this line was removed, added or moved")
            count, head = count + 1, record["hash"]
    if expect_head and not hmac.compare_digest(expect_head, head):
        return Verdict(False, count, head, count, "log does not end at the expected head")
    return Verdict(True, count, head)
